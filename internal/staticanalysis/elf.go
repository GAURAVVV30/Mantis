package staticanalysis

import (
	"context"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
)

// AnalyzeELF safely parses ELF headers, program headers, sections, dynamic symbols, and build IDs
// without executing or loading the binary into the host dynamic linker.
func AnalyzeELF(ctx context.Context, path string, size int64, caseID, jobID, artifactID, sha256Hex string, now time.Time) (*ELFInfo, []Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	var info *ELFInfo
	var findings []Finding
	var parseErr error

	func() {
		defer func() {
			if r := recover(); r != nil {
				parseErr = fmt.Errorf("elf parser recovered from malformed input: %v", r)
			}
		}()

		sr := io.NewSectionReader(f, 0, size)
		ef, err := elf.NewFile(sr)
		if err != nil {
			parseErr = fmt.Errorf("parse ELF: %w", err)
			return
		}
		defer ef.Close()

		elfInfo := &ELFInfo{
			Class:          ef.Class.String(),
			Endianness:     ef.Data.String(),
			Machine:        ef.Machine.String(),
			Type:           ef.Type.String(),
			EntryPoint:     ef.Entry,
			ProgramHeaders: len(ef.Progs),
			SectionHeaders: len(ef.Sections),
			Imports: ImportExportSummary{
				Note: "Dynamic symbols are static references only and do not prove runtime invocation.",
			},
		}

		for i, p := range ef.Progs {
			if ctx.Err() != nil {
				parseErr = ctx.Err()
				return
			}
			if p.Type == elf.PT_INTERP && p.Filesz > 0 && p.Filesz < 512 {
				buf := make([]byte, p.Filesz)
				if _, rErr := p.Open().Read(buf); rErr == nil || rErr == io.EOF {
					elfInfo.Interpreter = strings.TrimRight(string(buf), "\x00")
				}
			}
			if (p.Flags&elf.PF_W != 0) && (p.Flags&elf.PF_X != 0) {
				elfInfo.HasWXSegment = true
				findings = append(findings, newStructuralFinding(
					caseID, jobID, artifactID, sha256Hex, "elfanalysis", "ST-ELF-WX-SEGMENT",
					"structural_permissions", "medium", ClassParserDerived, ConfidenceHigh,
					fmt.Sprintf("ELF program header %d has PF_W|PF_X permissions", i),
					fmt.Sprintf("phdr:%d", i), p.Flags.String(),
					"Writable and executable segment allows self-modifying code or runtime unpacking.",
					"Some custom runtimes or JITs request W+X segments.", now,
				))
			}
		}

		var hasModinfo, hasThisModule bool
		for _, sec := range ef.Sections {
			if ctx.Err() != nil {
				parseErr = ctx.Err()
				return
			}
			if sec.Name == ".modinfo" {
				hasModinfo = true
			}
			if sec.Name == ".gnu.linkonce.this_module" {
				hasThisModule = true
			}
			if sec.Type == elf.SHT_RELA || sec.Type == elf.SHT_REL {
				elfInfo.HasRelocations = true
			}
			if sec.Name == ".note.gnu.build-id" && sec.Size > 16 && sec.Size < 512 {
				if data, dErr := sec.Data(); dErr == nil && len(data) > 16 {
					elfInfo.BuildID = hex.EncodeToString(data[16:])
				}
			}
			var ent float64
			if sec.Type != elf.SHT_NOBITS && sec.Size > 0 {
				ent = sectionEntropy(sec.Open(), int64(sec.Size))
			}
			wx := (sec.Flags&elf.SHF_WRITE != 0) && (sec.Flags&elf.SHF_EXECINSTR != 0)
			elfInfo.Sections = append(elfInfo.Sections, SectionInfo{
				Name:               sec.Name,
				VirtualAddress:     sec.Addr,
				VirtualSize:        sec.Size,
				RawOffset:          sec.Offset,
				RawSize:            sec.Size,
				Entropy:            ent,
				Characteristics:    sec.Flags.String(),
				WritableExecutable: wx,
			})
			if ent >= 7.2 {
				findings = append(findings, newStructuralFinding(
					caseID, jobID, artifactID, sha256Hex, "elfanalysis", "ST-ELF-HIGH-ENTROPY",
					"structural_entropy", "medium", ClassHeuristicInference, ConfidenceMedium,
					fmt.Sprintf("ELF section %q has high Shannon entropy (%.2f)", sec.Name, ent),
					"section:"+sec.Name, fmt.Sprintf("%.2f", ent),
					"High entropy may indicate packing, compression, or embedded data; not proof of maliciousness.",
					"Compressed debug/resource sections can also have high entropy.", now,
				))
			}
		}

		if libs, lErr := ef.ImportedLibraries(); lErr == nil {
			sort.Strings(libs)
			elfInfo.DynamicLibraries = libs
			elfInfo.Imports.Libraries = libs
		}
		if syms, sErr := ef.DynamicSymbols(); sErr == nil {
			names := make([]string, 0, len(syms))
			for _, s := range syms {
				if s.Name != "" {
					names = append(names, s.Name)
				}
			}
			sort.Strings(names)
			if len(names) > 512 {
				names = names[:512]
				elfInfo.ParserWarnings = append(elfInfo.ParserWarnings, "dynamic symbols truncated to 512 entries")
			}
			elfInfo.DynamicSymbols = names
			elfInfo.Imports.Symbols = names
			elfInfo.Imports.APIFamilyHypotheses = classifyAPIFamilies(names)
		}

		if ef.Type == elf.ET_REL && (hasModinfo || hasThisModule) {
			elfInfo.KernelModuleCandidate = true
			elfInfo.KernelHintNote = "Relocatable ELF with .modinfo or .gnu.linkonce.this_module; verify kernel compatibility via Stage 21 before loading."
		}

		info = elfInfo
	}()

	return info, findings, parseErr
}
