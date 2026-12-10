package app

import (
	"os"
	"strings"
	"testing"

	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/shared"
)

const nmapBasic = "testdata/scans/nmap-basic.xml"

// TestNmapResults checks that a hand-written nmap scan becomes observations
// with nmap provenance, and that evidence is opt-in like a Nessus Result's.
func TestNmapResults(t *testing.T) {
	got := runInvoke(t, nil, "results", nmapBasic)
	if got.code != 0 {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	lines := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("records = %d, want 4:\n%s", len(lines), got.stdout)
	}
	for i, line := range lines {
		var o ckrecord.Observation
		rec := ckrecord.Rec{Kind: "observation", Raw: []byte(line), Line: i + 1}
		if err := rec.Decode(&o, 1); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		if err := shared.Validate(&o); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		if o.Scanner != "nmap" || o.Evidence != "" {
			t.Errorf("line %d: %+v", i+1, o)
		}
	}
	if !strings.Contains(lines[0], `"check_id":"smb-os-discovery"`) {
		t.Errorf("first observation = %s", lines[0])
	}

	withOutput := runInvoke(t, nil, "results", "--output", nmapBasic)
	if withOutput.code != 0 || !strings.Contains(withOutput.stdout, `"evidence":"Example Web Site"`) {
		t.Errorf("--output exit = %d, stdout = %s", withOutput.code, tail(withOutput.stdout))
	}
	if filtered := runInvoke(t, nil, "results", "--min-severity", "low", nmapBasic); filtered.stdout != "" {
		t.Errorf("--min-severity low kept unseverity observations: %s", tail(filtered.stdout))
	}
}

// TestNmapAssets checks the shared host/component/service model, its stable
// order and its provenance.
func TestNmapAssets(t *testing.T) {
	got := runInvoke(t, nil, "assets", nmapBasic)
	if got.code != 0 {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	var kinds []string
	var hosts []string
	for i, line := range strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n") {
		kind := kindOfLine(line)
		kinds = append(kinds, kind)
		rec := ckrecord.Rec{Kind: kind, Raw: []byte(line), Line: i + 1}
		switch kind {
		case ckrecord.KindHost:
			var h ckrecord.Host
			if err := rec.Decode(&h, 1); err != nil {
				t.Fatalf("line %d: %v", i+1, err)
			}
			if h.Scanner != "nmap" || h.ObservedAt == "" {
				t.Errorf("line %d: host has no provenance: %+v", i+1, h)
			}
			if h.Hostname == "" && len(h.IPs) == 0 && len(h.MACs) == 0 {
				t.Errorf("line %d: host has no identity", i+1)
			}
			hosts = append(hosts, h.Hostname)
		case ckrecord.KindComponent:
			var c ckrecord.Component
			if err := rec.Decode(&c, 1); err != nil {
				t.Fatalf("line %d: %v", i+1, err)
			}
			if c.Type != ckrecord.ComponentOS || c.Product == "" || c.Scanner != "nmap" {
				t.Errorf("line %d: component = %+v", i+1, c)
			}
		case ckrecord.KindService:
			var s ckrecord.Service
			if err := rec.Decode(&s, 1); err != nil {
				t.Fatalf("line %d: %v", i+1, err)
			}
			if s.Port < 1 || s.Protocol != ckrecord.ProtocolTCP && s.Protocol != ckrecord.ProtocolUDP || s.Scanner != "nmap" {
				t.Errorf("line %d: service = %+v", i+1, s)
			}
		default:
			t.Errorf("line %d: unexpected kind %q", i+1, kind)
		}
	}
	want := []string{"host", "component", "service", "service", "host", "component", "service", "service", "service"}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Errorf("kinds = %v, want %v", kinds, want)
	}
	if strings.Join(hosts, ",") != "db.example.test,web.example.test" {
		t.Errorf("host order = %v", hosts)
	}
}

// TestNmapSharedVerbs feeds the nmap XML to the verbs that usually read a
// Nessus scan or an observation stream. They must not need a Nessus field.
func TestNmapSharedVerbs(t *testing.T) {
	results := runInvoke(t, nil, "results", nmapBasic)
	if results.code != 0 {
		t.Fatalf("results: %d %q", results.code, results.stderr)
	}
	for _, c := range []struct {
		name string
		args []string
	}{
		{"items", []string{"items", nmapBasic}},
		{"merge", []string{"merge", nmapBasic}},
	} {
		got := runInvoke(t, nil, c.args...)
		if got.code != 0 || got.stdout != results.stdout {
			t.Errorf("%s differs: exit %d stderr %q\n--- got\n%s\n--- want\n%s", c.name, got.code, got.stderr, tail(got.stdout), tail(results.stdout))
		}
	}
	diff := runInvoke(t, nil, "diff", nmapBasic, nmapBasic)
	if diff.code != 0 {
		t.Fatalf("diff: %d %q", diff.code, diff.stderr)
	}
	if c := strings.Count(diff.stdout, `"state":"present"`); c != 4 {
		t.Errorf("diff present records = %d, want 4:\n%s", c, diff.stdout)
	}
}

// TestNmapContentDetection checks that a scanner is chosen by the XML root,
// from stdin too, and that a mixed input list keeps its order.
func TestNmapContentDetection(t *testing.T) {
	src, err := os.ReadFile(nmapBasic)
	if err != nil {
		t.Fatal(err)
	}
	fromStdin := runInvoke(t, src, "results")
	if fromStdin.code != 0 || strings.Count(fromStdin.stdout, `"scanner":"nmap"`) != 4 {
		t.Errorf("stdin detection: exit %d stderr %q stdout %s", fromStdin.code, fromStdin.stderr, tail(fromStdin.stdout))
	}
	mixed := runInvoke(t, nil, "results", "testdata/scans/pro-10.nessus", nmapBasic)
	if mixed.code != 0 {
		t.Fatalf("mixed inputs: %d %q", mixed.code, mixed.stderr)
	}
	if strings.Count(mixed.stdout, `"scanner":"nmap"`) != 4 || !strings.Contains(mixed.stdout, `"scanner":"nessus"`) {
		t.Errorf("mixed output lacks one scanner: %s", tail(mixed.stdout))
	}
}

// TestNmapTruncated checks that complete hosts survive a cut and the problem
// record comes last, for both source shapes.
func TestNmapTruncated(t *testing.T) {
	src, err := os.ReadFile(nmapBasic)
	if err != nil {
		t.Fatal(err)
	}
	cut := strings.Index(string(src), `<host starttime="1700000013"`) + 80
	truncated := src[:cut]
	for _, args := range [][]string{{"assets"}, {"results"}, {"items"}} {
		got := runInvoke(t, truncated, args...)
		if got.code != 1 {
			t.Errorf("%v exit = %d, want 1", args, got.code)
			continue
		}
		if !strings.Contains(got.stdout, `"kind":"problem"`) || !strings.Contains(got.stderr, "broken XML") {
			t.Errorf("%v has no truncation problem: stdout %s stderr %q", args, tail(got.stdout), got.stderr)
		}
		if !strings.Contains(got.stdout, `"kind":"host"`) && !strings.Contains(got.stdout, `"kind":"observation"`) {
			t.Errorf("%v emitted no complete-host records: %s", args, tail(got.stdout))
		}
		last := strings.TrimSpace(got.stdout)
		if !strings.HasPrefix(last[strings.LastIndex(last, "\n")+1:], `{"kind":"problem"`) {
			t.Errorf("%v: problem record is not last: %s", args, last)
		}
	}
}

// TestNmapMalformedValues checks that bad scanner values are problems the
// parser can recover from, while still emitting the good records.
func TestNmapMalformedValues(t *testing.T) {
	got := runInvoke(t, nil, "assets", "testdata/scans/nmap-edge.xml")
	if got.code != 1 {
		t.Fatalf("exit = %d, want 1; stderr = %q", got.code, got.stderr)
	}
	for _, want := range []string{
		`portid "not-a-number" is not 1-65535`,
		"skipping a script with no id",
		"has no name or address",
		"port 8443/tcp is reported twice",
	} {
		if !strings.Contains(got.stderr, want) {
			t.Errorf("stderr %q is missing %q", got.stderr, want)
		}
	}
	if strings.Contains(got.stdout, `"port":3868`) {
		t.Errorf("sctp port became a service:\n%s", got.stdout)
	}
	if strings.Contains(got.stdout, `"product":"Other"`) {
		t.Errorf("later duplicate service won:\n%s", got.stdout)
	}
	if !strings.Contains(got.stdout, `"kind":"host"`) || !strings.Contains(got.stdout, `"kind":"service"`) {
		t.Errorf("good records missing:\n%s", got.stdout)
	}
}

// TestNmapRefusesNessusOnlyShapes keeps the lossless verbs honest.
func TestNmapRefusesNessusOnlyShapes(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"results", "--raw", nmapBasic}, "nmap scans have no lossless record kind"},
		{[]string{"items", "--raw", nmapBasic}, "nmap scans have no lossless record kind"},
		{[]string{"merge", "--raw", nmapBasic}, "nmap scans have no lossless record kind"},
		{[]string{"diff", "--raw", nmapBasic, nmapBasic}, "nmap scans have no lossless record kind"},
		{[]string{"hosts", nmapBasic}, "nmap has no nessus-host records"},
		{[]string{"scan", nmapBasic}, "nmap has no scan-summary record kind"},
	} {
		got := runInvoke(t, nil, c.args...)
		if got.code != 1 || !strings.Contains(got.stderr, c.want) {
			t.Errorf("%v: exit %d, stderr %q, want %q", c.args, got.code, got.stderr, c.want)
		}
		if !strings.Contains(got.stdout, `"kind":"problem"`) {
			t.Errorf("%v: no problem record: %s", c.args, got.stdout)
		}
	}
}

// TestNmapEntityRefused checks the DTD entity rule through the command line.
func TestNmapEntityRefused(t *testing.T) {
	got := runInvoke(t, nil, "assets", "testdata/scans/nmap-entity.xml")
	if got.code != 1 || !strings.Contains(got.stderr, "refusing an ENTITY declaration") {
		t.Errorf("exit = %d, stderr = %q", got.code, got.stderr)
	}
}

// TestNmapPlain checks that plain output uses the shared target rules.
func TestNmapPlain(t *testing.T) {
	assets := runInvoke(t, nil, "assets", "--plain", nmapBasic)
	if assets.code != 0 {
		t.Fatalf("assets --plain: %d %q", assets.code, assets.stderr)
	}
	want := "db.example.test\n" +
		"db.example.test\ndb.example.test:5432\ndb.example.test:8080\n" +
		"web.example.test\n" +
		"web.example.test\nweb.example.test:22\nweb.example.test:53\nweb.example.test:80\n"
	if assets.stdout != want {
		t.Errorf("plain assets:\n--- got\n%s--- want\n%s", assets.stdout, want)
	}
	results := runInvoke(t, nil, "results", "--plain", nmapBasic)
	if results.code != 0 || results.stdout != "web.example.test\nweb.example.test:22\nweb.example.test:80\ndb.example.test:8080\n" {
		t.Errorf("plain results: exit %d stdout %q", results.code, results.stdout)
	}
}
