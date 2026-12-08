package yara

import "os/exec"

// EngineMode identifies the active YARA engine.
type EngineMode string

const (
	EnginePureGoSubset EngineMode = "pure_go_subset"
	EngineLibYaraCLI   EngineMode = "libyara_cli"
)

// EngineCapability reports detected YARA engines without mislabeling the pure-Go subset as full YARA.
type EngineCapability struct {
	ActiveEngine    EngineMode `json:"active_engine"`
	LibYaraFound    bool       `json:"libyara_found"`
	LibYaraPath     string     `json:"libyara_path,omitempty"`
	FullYaraSupport bool       `json:"full_yara_support"`
	Note            string     `json:"note"`
}

// DetectEngineCapability checks whether external `yara` is available on the host.
func DetectEngineCapability() EngineCapability {
	if p, err := exec.LookPath("yara"); err == nil {
		return EngineCapability{
			ActiveEngine:    EngineLibYaraCLI,
			LibYaraFound:    true,
			LibYaraPath:     p,
			FullYaraSupport: true,
			Note:            "External yara binary detected; pure_go_subset remains available for zero-CGO offline scanning.",
		}
	}
	return EngineCapability{
		ActiveEngine:    EnginePureGoSubset,
		LibYaraFound:    false,
		FullYaraSupport: false,
		Note:            "External yara binary absent; using pure_go_subset (supports literal/nocase/wide/hex-wildcard and any/all conditions).",
	}
}

// FeatureSupport describes support for a specific YARA language feature.
type FeatureSupport struct {
	Feature string `json:"feature"`
	Support string `json:"support"` // supported, partial, unsupported
	Notes   string `json:"notes"`
}

// CompatibilityMatrix returns the explicit pure_go_subset YARA compatibility matrix.
func CompatibilityMatrix() []FeatureSupport {
	return []FeatureSupport{
		{Feature: "rule_metadata", Support: "supported", Notes: "meta: key/value pairs extracted with attribution"},
		{Feature: "text_strings", Support: "supported", Notes: "quoted literal strings"},
		{Feature: "text_modifiers", Support: "partial", Notes: "nocase and wide supported; xor/base64/fullword unsupported"},
		{Feature: "hex_strings_wildcards", Support: "partial", Notes: "byte sequences and ?? wildcards supported; jumps/alternatives unsupported"},
		{Feature: "conditions", Support: "partial", Notes: "any of them / all of them supported; integer/bitwise/for-loop expressions unsupported"},
		{Feature: "modules_pe_elf_math", Support: "unsupported", Notes: "use internal/staticanalysis for PE/ELF/entropy instead of YARA modules"},
		{Feature: "includes_external_vars", Support: "unsupported", Notes: "single-file self-contained rules only"},
	}
}
