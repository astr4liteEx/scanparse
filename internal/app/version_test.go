package app

// S7/N1: scanparse reads Nessus and never sets report's format. Only report
// advertises `format`.
import (
	"encoding/json"
	"testing"
)

func TestVersionDoesNotAdvertiseReportFormat(t *testing.T) {
	for _, args := range [][]string{{"version", "--json"}, {"--version"}} {
		r := runInvoke(t, nil, args...)
		if r.code != 0 {
			t.Fatalf("%v: exit %d, stderr %q", args, r.code, r.stderr)
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(r.stdout), &rec); err != nil {
			t.Fatalf("%v: %v (output %q)", args, err, r.stdout)
		}
		if rec["kind"] != "version" {
			t.Fatalf("%v: kind = %v", args, rec["kind"])
		}
		if _, ok := rec["format"]; ok {
			t.Fatalf("%v: advertises format; only report sets it", args)
		}
	}
}
