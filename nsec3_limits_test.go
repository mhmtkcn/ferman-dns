package main

import (
	"strings"
	"testing"
)

func TestZoneRejectsNonzeroNSEC3Iterations(t *testing.T) {
	for _, record := range []string{
		"@ NSEC3PARAM 1 0 65535 -",
		"00000000000000000000000000000000 NSEC3 1 0 65535 - 00000000000000000000000000000000 A",
		"@ NSEC3PARAM 1 0 1 -",
	} {
		_, err := parseZone(limitsZone+"\n"+record+"\n", "example.com.")
		if err == nil || !strings.Contains(err.Error(), "zero extra iterations") {
			t.Errorf("%s: expected NSEC3 iteration error, got %v", record, err)
		}
	}
	if _, err := parseZone(limitsZone+"\n@ NSEC3PARAM 1 0 0 -\n", "example.com."); err != nil {
		t.Fatalf("zero iterations must remain supported: %v", err)
	}
}
