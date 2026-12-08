package yara

import (
	"context"
	"testing"
)

func FuzzYaraParseAndScan(f *testing.F) {
	f.Add(`rule R1 { strings: $a = "hello" condition: $a }`, []byte("hello world"))
	f.Add(`rule R2 { strings: $h = { DE AD ?? EF } condition: all of them }`, []byte("\xde\xad\x00\xef"))
	f.Fuzz(func(t *testing.T, ruleRaw string, data []byte) {
		cr, err := ParseRule(ruleRaw, "fuzz", "v1")
		if err != nil {
			return
		}
		_, _ = ScanBytes(context.Background(), data, []*CompiledRule{cr})
	})
}
