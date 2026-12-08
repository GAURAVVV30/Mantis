package yara

import (
	"context"
	"testing"
)

func TestYaraValidationParseScanAndCorrelate(t *testing.T) {
	if err := ValidateRule("not a rule"); err == nil {
		t.Fatal("expected invalid rule error")
	}

	raw := `rule Test_Signator_Beacon : trojan {
		meta:
			author = "MANTIS"
			family = "TestBeacon"
			description = "Detects synthetic beacon string and hex"
		strings:
			$s1 = "C2_BEACON_HELLO" nocase
			$h1 = { DE AD ?? EF }
		condition:
			all of them
	}`
	cr, err := ParseRule(raw, "signator_rules", "v1")
	if err != nil {
		t.Fatalf("ParseRule: %v", err)
	}
	if cr.Metadata.Family != "TestBeacon" || len(cr.Patterns) != 2 {
		t.Fatalf("unexpected parsed rule: %+v", cr.Metadata)
	}

	payload := []byte("prefix c2_beacon_hello middle \xde\xad\x99\xef suffix")
	matches, err := ScanBytes(context.Background(), payload, []*CompiledRule{cr})
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 match, got %d err=%v", len(matches), err)
	}
	if len(SearchMetadata([]*CompiledRule{cr}, "TestBeacon")) != 1 {
		t.Fatal("expected SearchMetadata hit")
	}
	corr := CorrelateMatches(matches, []string{"testbeacon"})
	if len(corr) != 1 || corr[0]["corroborated"] != true {
		t.Fatalf("expected corroborated match, got %+v", corr)
	}

	cap := DetectEngineCapability()
	if cap.ActiveEngine == "" || len(CompatibilityMatrix()) == 0 {
		t.Fatalf("unexpected engine capability/matrix: %+v", cap)
	}
}
