package staticanalysis

import (
	"context"
	"debug/pe"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	peFlagWrite = 0x80000000
	peFlagExec  = 0x20000000
)

// AnalyzePE safely parses Windows PE headers, sections, imports, data directories, and overlays
// without loading or executing the binary.
func AnalyzePE(ctx context.Context, path string, size int64, caseID, jobID, artifactID, sha256Hex string, now time.Time) (*PEInfo, []Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	var info *PEInfo
	var findings []Finding
	var parseErr error

	func() {
		defer func() {
			if r := recover(); r != nil {
				parseErr = fmt.Errorf("pe parser recovered from malformed input: %v", r)
			}
		}()

		sr := io.NewSectionReader(f, 0, size)
		pf, err := pe.NewFile(sr)
		if err != nil {
			parseErr = fmt.Errorf("parse PE: %w", err)
			return
		}
		defer pf.Close()

		peInfo := &PEInfo{
			Machine:         fmt.Sprintf("0x%04x", pf.FileHeader.Machine),
			SectionCount:    int(pf.FileHeader.NumberOfSections),
			TimeDateStamp:   pf.FileHeader.TimeDateStamp,
			TimestampNote:   "PE TimeDateStamp is untrusted metadata and can be forged or zeroed.",
			Characteristics: pf.FileHeader.Characteristics,
			Imports: ImportExportSummary{
				Note: "Imported functions are static references only and do not prove execution.",
			},
		}

		var ddCount int
		switch oh := pf.OptionalHeader.(type) {
		case *pe.OptionalHeader32:
			peInfo.Format = "PE32"
			peInfo.EntryPointRVA = oh.AddressOfEntryPoint
			peInfo.ImageBase = uint64(oh.ImageBase)
			peInfo.SizeOfImage = oh.SizeOfImage
			peInfo.Subsystem = oh.Subsystem
			peInfo.DLLCharacteristics = oh.DllCharacteristics
			ddCount = len(oh.DataDirectory)
			peInfo.DataDirectories, peInfo.HasCertificateDir, peInfo.HasDebugDir, peInfo.HasResourceDir = inspectPEDataDirs(oh.DataDirectory[:])
		case *pe.OptionalHeader64:
			peInfo.Format = "PE32+"
			peInfo.EntryPointRVA = oh.AddressOfEntryPoint
			peInfo.ImageBase = oh.ImageBase
			peInfo.SizeOfImage = oh.SizeOfImage
			peInfo.Subsystem = oh.Subsystem
			peInfo.DLLCharacteristics = oh.DllCharacteristics
			ddCount = len(oh.DataDirectory)
			peInfo.DataDirectories, peInfo.HasCertificateDir, peInfo.HasDebugDir, peInfo.HasResourceDir = inspectPEDataDirs(oh.DataDirectory[:])
		default:
			peInfo.Format = "unknown_pe"
			peInfo.ParserWarnings = append(peInfo.ParserWarnings, "missing or unrecognized PE optional header")
		}
		_ = ddCount

		var maxRawEnd int64
		entryInExec := false
		for _, sec := range pf.Sections {
			if ctx.Err() != nil {
				parseErr = ctx.Err()
				return
			}
			ent := sectionEntropy(sec.Open(), int64(sec.Size))
			wx := (sec.Characteristics&peFlagWrite != 0) && (sec.Characteristics&peFlagExec != 0)
			if sec.Characteristics&peFlagExec != 0 &&
				peInfo.EntryPointRVA >= sec.VirtualAddress &&
				peInfo.EntryPointRVA < sec.VirtualAddress+sec.VirtualSize {
				entryInExec = true
			}
			rawEnd := int64(sec.Offset) + int64(sec.Size)
			if rawEnd > maxRawEnd && rawEnd <= size {
				maxRawEnd = rawEnd
			}
			peInfo.Sections = append(peInfo.Sections, SectionInfo{
				Name:               sec.Name,
				VirtualAddress:     uint64(sec.VirtualAddress),
				VirtualSize:        uint64(sec.VirtualSize),
				RawOffset:          uint64(sec.Offset),
				RawSize:            uint64(sec.Size),
				Entropy:            ent,
				Characteristics:    fmt.Sprintf("0x%08x", sec.Characteristics),
				WritableExecutable: wx,
			})

			if ent >= 7.2 {
				findings = append(findings, newStructuralFinding(
					caseID, jobID, artifactID, sha256Hex, "peanalysis", "ST-PE-HIGH-ENTROPY",
					"structural_entropy", "medium", ClassHeuristicInference, ConfidenceMedium,
					fmt.Sprintf("PE section %q has high Shannon entropy (%.2f)", sec.Name, ent),
					"section:"+sec.Name, fmt.Sprintf("%.2f", ent),
					"High entropy may indicate packing, compression, or encryption; not proof of maliciousness.",
					"Legitimate installers and compressed resources also exhibit high entropy.", now,
				))
			}
			if wx {
				findings = append(findings, newStructuralFinding(
					caseID, jobID, artifactID, sha256Hex, "peanalysis", "ST-PE-WX-SECTION",
					"structural_permissions", "medium", ClassParserDerived, ConfidenceHigh,
					fmt.Sprintf("PE section %q is both writable and executable", sec.Name),
					"section:"+sec.Name, fmt.Sprintf("0x%08x", sec.Characteristics),
					"Writable+executable sections can support runtime code modification or unpacking.",
					"Some legacy or JIT binaries use W+X sections benignly.", now,
				))
			}
		}

		if peInfo.EntryPointRVA != 0 && len(pf.Sections) > 0 && !entryInExec {
			findings = append(findings, newStructuralFinding(
				caseID, jobID, artifactID, sha256Hex, "peanalysis", "ST-PE-EP-OUTSIDE-EXEC",
				"structural_entrypoint", "medium", ClassParserDerived, ConfidenceMedium,
				fmt.Sprintf("PE entry point RVA 0x%x is outside executable sections", peInfo.EntryPointRVA),
				"optional_header.entry_point", fmt.Sprintf("0x%x", peInfo.EntryPointRVA),
				"Entry point outside standard executable sections can occur in packed or custom-linked binaries.",
				"May also appear in non-standard toolchains.", now,
			))
		}

		if maxRawEnd > 0 && size > maxRawEnd {
			peInfo.OverlayOffset = maxRawEnd
			peInfo.OverlaySize = size - maxRawEnd
			findings = append(findings, newStructuralFinding(
				caseID, jobID, artifactID, sha256Hex, "peanalysis", "ST-PE-OVERLAY",
				"embedded_overlay", "low", ClassDirectlyObserved, ConfidenceHigh,
				fmt.Sprintf("PE contains %d bytes of appended overlay data at offset %d", peInfo.OverlaySize, peInfo.OverlayOffset),
				fmt.Sprintf("offset:%d", peInfo.OverlayOffset), fmt.Sprintf("%d", peInfo.OverlaySize),
				"Appended overlay data may hold installer payloads, signatures, or appended artifacts.",
				"Signed binaries and self-extracting installers commonly have overlays.", now,
			))
		}

		if libs, libErr := pf.ImportedLibraries(); libErr == nil {
			sort.Strings(libs)
			peInfo.Imports.Libraries = libs
		}
		if syms, symErr := pf.ImportedSymbols(); symErr == nil {
			sort.Strings(syms)
			if len(syms) > 512 {
				syms = syms[:512]
				peInfo.ParserWarnings = append(peInfo.ParserWarnings, "imported symbols truncated to 512 entries")
			}
			peInfo.Imports.Symbols = syms
			peInfo.Imports.APIFamilyHypotheses = classifyAPIFamilies(syms)
		}

		info = peInfo
	}()

	return info, findings, parseErr
}

func inspectPEDataDirs(dirs []pe.DataDirectory) ([]string, bool, bool, bool) {
	names := []string{
		"export", "import", "resource", "exception", "security", "basereloc",
		"debug", "architecture", "globalptr", "tls", "load_config", "bound_import",
		"iat", "delay_import", "clr_runtime", "reserved",
	}
	var present []string
	var hasCert, hasDebug, hasRes bool
	for i, d := range dirs {
		if d.Size == 0 && d.VirtualAddress == 0 {
			continue
		}
		label := fmt.Sprintf("dir_%d", i)
		if i < len(names) {
			label = names[i]
		}
		present = append(present, label)
		switch i {
		case 2:
			hasRes = true
		case 4:
			hasCert = true
		case 6:
			hasDebug = true
		}
	}
	return present, hasCert, hasDebug, hasRes
}

func sectionEntropy(r io.Reader, maxRead int64) float64 {
	if r == nil || maxRead <= 0 {
		return 0
	}
	if maxRead > 16<<20 {
		maxRead = 16 << 20
	}
	var counts [256]uint64
	var total uint64
	buf := make([]byte, 32*1024)
	lr := io.LimitReader(r, maxRead)
	for {
		n, err := lr.Read(buf)
		for i := 0; i < n; i++ {
			counts[buf[i]]++
		}
		total += uint64(n)
		if err != nil {
			break
		}
	}
	if total == 0 {
		return 0
	}
	var ent float64
	fTotal := float64(total)
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / fTotal
		ent -= p * math.Log2(p)
	}
	return math.Round(ent*100) / 100
}

func classifyAPIFamilies(symbols []string) map[string][]string {
	rules := map[string][]string{
		"process_manipulation":  {"createprocess", "openprocess", "writeprocessmemory", "createremotethread", "execve", "fork", "ptrace"},
		"memory_management":     {"virtualalloc", "virtualprotect", "mmap", "mprotect", "heapalloc"},
		"network_communication": {"wsastartup", "internetopen", "httpopenrequest", "connect", "socket", "send", "recv", "getaddrinfo"},
		"cryptographic_ops":     {"cryptencrypt", "cryptdecrypt", "bcrypt", "evp_"},
		"persistence_related":   {"regsetvalue", "createservice", "startservice"},
		"file_modification":     {"createfile", "writefile", "deletefile", "unlink", "chmod"},
		"anti_analysis_related": {"isdebuggerpresent", "checkremotedebugger", "gettickcount", "sleep"},
	}
	out := make(map[string][]string)
	for _, sym := range symbols {
		lower := strings.ToLower(sym)
		for fam, keywords := range rules {
			for _, kw := range keywords {
				if strings.Contains(lower, kw) {
					if len(out[fam]) < 16 {
						out[fam] = append(out[fam], sym)
					}
					break
				}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func newStructuralFinding(
	caseID, jobID, artifactID, sha256Hex, analyzerName, ruleID, category, severity string,
	evClass EvidenceClass, conf ConfidenceLevel, desc, region, obs, interp, lim string, now time.Time,
) Finding {
	return Finding{
		FindingID:       deterministicFindingID(artifactID, ruleID, region),
		CaseID:          caseID,
		JobID:           jobID,
		ArtifactID:      artifactID,
		SHA256:          sha256Hex,
		AnalyzerName:    analyzerName,
		AnalyzerVersion: AnalyzerVersion,
		RuleID:          ruleID,
		Category:        category,
		Severity:        severity,
		EvidenceClass:   evClass,
		Confidence:      conf,
		Description:     desc,
		Region:          region,
		ObservedValue:   obs,
		Interpretation:  interp,
		Limitations:     lim,
		Timestamp:       now,
		ProvenanceRef:   artifactID,
	}
}
