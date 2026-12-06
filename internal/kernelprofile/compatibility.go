package kernelprofile

import (
	"bytes"
	"context"
	"debug/elf"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

const maxInspectBytes = 64 << 20 // 64 MiB

// CompatibilityReport captures genuine ELF/modinfo compatibility checks against a KernelProfile.
// It never relies solely on filename or extension.
type CompatibilityReport struct {
	Compatible           bool          `json:"compatible"`
	ArtifactClass        ArtifactClass `json:"artifact_class"`
	DetectedFormat       string        `json:"detected_format"`
	ELFClass             string        `json:"elf_class,omitempty"`
	ELFMachine           string        `json:"elf_machine,omitempty"`
	ELFType              string        `json:"elf_type,omitempty"`
	Architecture         string        `json:"architecture,omitempty"`
	Vermagic             string        `json:"vermagic,omitempty"`
	ModuleName           string        `json:"module_name,omitempty"`
	License              string        `json:"license,omitempty"`
	Depends              []string      `json:"depends,omitempty"`
	KernelSymbolHints    []string      `json:"kernel_symbol_hints,omitempty"`
	RequiredCapabilities []string      `json:"required_capabilities,omitempty"`
	MismatchReasons      []string      `json:"mismatch_reasons,omitempty"`
	Limitations          []string      `json:"limitations,omitempty"`
}

// InspectCompatibility inspects an artifact on disk (via O_NOFOLLOW) or raw bytes and evaluates
// genuine compatibility with the selected KernelProfile.
func InspectCompatibility(ctx context.Context, artifactPath string, prof KernelProfile) (CompatibilityReport, error) {
	if err := ctx.Err(); err != nil {
		return CompatibilityReport{}, err
	}
	f, err := os.OpenFile(artifactPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return CompatibilityReport{}, fmt.Errorf("open artifact for compatibility check: %w", err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return CompatibilityReport{}, fmt.Errorf("stat artifact: %w", err)
	}
	if !st.Mode().IsRegular() {
		return CompatibilityReport{}, fmt.Errorf("%w: artifact is not a regular file", ErrUnapprovedArtifact)
	}
	if st.Size() > maxInspectBytes {
		return CompatibilityReport{}, fmt.Errorf("%w: artifact exceeds %d bytes", ErrUnapprovedArtifact, maxInspectBytes)
	}
	sr := io.NewSectionReader(f, 0, st.Size())
	return InspectCompatibilityReader(ctx, sr, prof), nil
}

// InspectCompatibilityReader evaluates ELF/modinfo compatibility from a bounded ReaderAt.
func InspectCompatibilityReader(ctx context.Context, ra io.ReaderAt, prof KernelProfile) CompatibilityReport {
	rep := CompatibilityReport{
		ArtifactClass:  ClassUnknownKernel,
		DetectedFormat: "non_elf_or_unknown",
	}
	if ctx.Err() != nil {
		rep.MismatchReasons = append(rep.MismatchReasons, ctx.Err().Error())
		return rep
	}

	var magic [4]byte
	if _, err := ra.ReadAt(magic[:], 0); err != nil {
		rep.Limitations = append(rep.Limitations, "Unable to read magic bytes; cannot verify ELF/kernel metadata.")
		rep.MismatchReasons = append(rep.MismatchReasons, "unreadable artifact header")
		return rep
	}
	if !bytes.Equal(magic[:], []byte{0x7f, 'E', 'L', 'F'}) {
		// Not an ELF binary (could be a script/PoC exploit artifact); allow observe_only only with explicit limitation.
		rep.DetectedFormat = "non_elf"
		rep.ArtifactClass = ClassKernelExploit
		rep.Limitations = append(rep.Limitations, "Non-ELF artifact: kernel version/architecture compatibility cannot be statically verified.")
		rep.Compatible = classSupportedByProfile(rep.ArtifactClass, prof)
		if !rep.Compatible {
			rep.MismatchReasons = append(rep.MismatchReasons, "artifact class not supported by profile")
		}
		return rep
	}

	var parseErr error
	func() {
		defer func() {
			if r := recover(); r != nil {
				parseErr = fmt.Errorf("elf parser panic recovered: %v", r)
			}
		}()
		ef, err := elf.NewFile(ra)
		if err != nil {
			parseErr = err
			return
		}
		defer ef.Close()

		rep.DetectedFormat = "ELF"
		rep.ELFClass = ef.Class.String()
		rep.ELFMachine = ef.Machine.String()
		rep.ELFType = ef.Type.String()
		rep.Architecture = mapELFMachineToArch(ef.Machine)

		var hasModinfo, hasThisModule bool
		for _, sec := range ef.Sections {
			if sec.Name == ".modinfo" && sec.Size > 0 && sec.Size <= 256*1024 {
				hasModinfo = true
				if data, dErr := sec.Data(); dErr == nil {
					parseModinfo(data, &rep)
				}
			}
			if sec.Name == ".gnu.linkonce.this_module" {
				hasThisModule = true
			}
		}

		// Inspect symbols safely (both SHT_SYMTAB and SHT_DYNSYM)
		var syms []elf.Symbol
		if s1, err := ef.Symbols(); err == nil {
			syms = append(syms, s1...)
		}
		if s2, err := ef.DynamicSymbols(); err == nil {
			syms = append(syms, s2...)
		}
		var hasInitModule, hasExploitSyms bool
		seenHints := map[string]bool{}
		for _, sym := range syms {
			switch sym.Name {
			case "__this_module", "init_module", "cleanup_module":
				hasInitModule = true
				if !seenHints[sym.Name] {
					seenHints[sym.Name] = true
					rep.KernelSymbolHints = append(rep.KernelSymbolHints, sym.Name)
				}
			case "commit_creds", "prepare_kernel_cred", "printk", "_printk", "register_kprobe", "finit_module":
				if !seenHints[sym.Name] {
					seenHints[sym.Name] = true
					rep.KernelSymbolHints = append(rep.KernelSymbolHints, sym.Name)
				}
				if sym.Name == "commit_creds" || sym.Name == "prepare_kernel_cred" || sym.Name == "finit_module" {
					hasExploitSyms = true
				}
			}
		}

		switch {
		case ef.Type == elf.ET_REL && (hasModinfo || hasThisModule):
			rep.ArtifactClass = ClassKernelModule
			rep.RequiredCapabilities = append(rep.RequiredCapabilities, "CAP_SYS_MODULE")
		case ef.Type == elf.ET_REL:
			rep.ArtifactClass = ClassELFKernelObject
			rep.Limitations = append(rep.Limitations, "Relocatable ELF object without .modinfo; may be an unlinked kernel object or LKM fragment.")
		case (ef.Type == elf.ET_EXEC || ef.Type == elf.ET_DYN) && (hasExploitSyms || hasInitModule):
			rep.ArtifactClass = ClassUserspaceKernelExploit
			rep.RequiredCapabilities = append(rep.RequiredCapabilities, "CAP_SYS_ADMIN_OR_EXPLOIT_PREREQ")
		case ef.Type == elf.ET_EXEC || ef.Type == elf.ET_DYN:
			rep.ArtifactClass = ClassUserspaceKernelExploit
			rep.Limitations = append(rep.Limitations, "User-space ELF without explicit kernel module metadata; compatibility evaluated by CPU architecture only.")
		default:
			rep.ArtifactClass = ClassUnknownKernel
		}
	}()

	if parseErr != nil {
		rep.MismatchReasons = append(rep.MismatchReasons, fmt.Sprintf("malformed ELF: %v", parseErr))
		rep.Compatible = false
		return rep
	}

	// Architecture check
	if rep.Architecture == "" || !strings.EqualFold(rep.Architecture, prof.Architecture) {
		rep.MismatchReasons = append(rep.MismatchReasons, fmt.Sprintf("architecture mismatch: artifact=%q profile=%q", rep.Architecture, prof.Architecture))
	}

	// Kernel vermagic check for LKMs
	if rep.ArtifactClass == ClassKernelModule {
		if rep.Vermagic == "" {
			rep.Limitations = append(rep.Limitations, "Kernel module lacks vermagic in .modinfo; exact kernel version compatibility is unverified.")
		} else if !vermagicMatchesProfile(rep.Vermagic, prof.KernelVersion) {
			rep.MismatchReasons = append(rep.MismatchReasons, fmt.Sprintf("vermagic mismatch: module=%q profile_kernel=%q", rep.Vermagic, prof.KernelVersion))
		}
	}

	if !classSupportedByProfile(rep.ArtifactClass, prof) {
		rep.MismatchReasons = append(rep.MismatchReasons, fmt.Sprintf("artifact class %q unsupported by profile %q", rep.ArtifactClass, prof.ProfileID))
	}

	rep.Compatible = len(rep.MismatchReasons) == 0
	return rep
}

func mapELFMachineToArch(m elf.Machine) string {
	switch m {
	case elf.EM_X86_64:
		return "x86_64"
	case elf.EM_AARCH64:
		return "aarch64"
	case elf.EM_386:
		return "x86"
	case elf.EM_ARM:
		return "arm"
	case elf.EM_RISCV:
		return "riscv64"
	default:
		return m.String()
	}
}

func parseModinfo(data []byte, rep *CompatibilityReport) {
	for _, entry := range bytes.Split(data, []byte{0}) {
		s := strings.TrimSpace(string(entry))
		if s == "" {
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			continue
		}
		switch k {
		case "vermagic":
			rep.Vermagic = v
		case "name":
			rep.ModuleName = v
		case "license":
			rep.License = v
		case "depends":
			if v != "" {
				rep.Depends = strings.Split(v, ",")
			}
		}
	}
}

func vermagicMatchesProfile(vermagic, profileKernelVersion string) bool {
	fields := strings.Fields(vermagic)
	if len(fields) == 0 {
		return false
	}
	modVer := fields[0]
	// Match major.minor prefix (e.g. "6.1." matches "6.1.90")
	pParts := strings.Split(profileKernelVersion, ".")
	mParts := strings.Split(modVer, ".")
	if len(pParts) < 2 || len(mParts) < 2 {
		return modVer == profileKernelVersion
	}
	return pParts[0] == mParts[0] && pParts[1] == mParts[1]
}

func classSupportedByProfile(c ArtifactClass, prof KernelProfile) bool {
	for _, s := range prof.SupportedArtifactClasses {
		if s == c {
			return true
		}
	}
	return false
}
