package verbs

import "testing"

func TestReadsVersionLinesAcrossWordings(t *testing.T) {
	out := "Information about this scan : \n\n  Nessus version : 5.2.1 (Nessus 5.2.4 is available - consider upgrading)\n" +
		"PLUGIN FEED VERSION : 201306260615\nScanner IP : 192.0.2.1\n"
	if got := infoValue(out, "nessus version"); got == nil || *got != "5.2.1" {
		t.Fatalf("nessus version = %v", got)
	}
	if got := infoValue(out, "plugin feed version"); got == nil || *got != "201306260615" {
		t.Fatalf("feed version = %v", got)
	}
	if got := infoValue(out, "nessus build"); got != nil {
		t.Fatalf("nessus build = %v", got)
	}
}
