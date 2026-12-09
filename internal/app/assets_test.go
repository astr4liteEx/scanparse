package app

import (
	"os"
	"strings"
	"testing"

	ckrecord "github.com/astr4liteEx/chainkit/record"
)

// TestAssetsGolden checks the shared host, component and service output on
// the reference snapshot's synthetic scan.
func TestAssetsGolden(t *testing.T) {
	got := runInvoke(t, nil, "assets", "testdata/scans/assets.nessus")
	if got.code != 0 {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	want, err := os.ReadFile("testdata/golden/assets.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if got.stdout != string(want) {
		t.Errorf("stdout differs\n--- got\n%s\n--- want\n%s", got.stdout, string(want))
	}
	for i, line := range strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n") {
		rec := ckrecord.Rec{Kind: kindOfLine(line), Raw: []byte(line), Line: i + 1}
		switch rec.Kind {
		case ckrecord.KindHost:
			var h ckrecord.Host
			if err := rec.Decode(&h, 1); err != nil {
				t.Fatalf("line %d: %v", i+1, err)
			}
			if h.Hostname == "" && len(h.IPs) == 0 && len(h.MACs) == 0 {
				t.Errorf("line %d: host has no identity", i+1)
			}
		case ckrecord.KindComponent:
			var c ckrecord.Component
			if err := rec.Decode(&c, 1); err != nil {
				t.Fatalf("line %d: %v", i+1, err)
			}
			if c.Type != ckrecord.ComponentOS && c.Type != ckrecord.ComponentHardware && c.Type != ckrecord.ComponentSoftware {
				t.Errorf("line %d: component type %q", i+1, c.Type)
			}
		case ckrecord.KindService:
			var s ckrecord.Service
			if err := rec.Decode(&s, 1); err != nil {
				t.Fatalf("line %d: %v", i+1, err)
			}
			if s.Port < 1 || s.Protocol != ckrecord.ProtocolTCP && s.Protocol != ckrecord.ProtocolUDP {
				t.Errorf("line %d: service %+v", i+1, s)
			}
		case ckrecord.KindProblem:
			var p ckrecord.Problem
			if err := rec.Decode(&p, 1); err != nil {
				t.Fatalf("line %d: %v", i+1, err)
			}
			if p.Level != ckrecord.Warning || !strings.Contains(p.Message, "cannot be identified") {
				t.Errorf("line %d: problem %+v", i+1, p)
			}
		default:
			t.Errorf("line %d: unexpected kind %q", i+1, rec.Kind)
		}
	}
}

func TestAssetsPackagesFlag(t *testing.T) {
	got := runInvoke(t, nil, "assets", "--packages", "testdata/scans/assets.nessus")
	if got.code != 0 {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stdout, `"package":{"manager":"dpkg"`) {
		t.Errorf("no package component with --packages:\n%s", got.stdout)
	}
}

// TestAssetsRefusesStreams keeps the source verbs honest: assets reads XML,
// not a records stream.
func TestAssetsRefusesStreams(t *testing.T) {
	got := runInvoke(t, []byte(`{"kind":"nessus-result"}`+"\n"), "assets")
	if got.code != 1 || !strings.Contains(got.stderr, "this is a JSON Lines stream") {
		t.Errorf("exit = %d, stderr = %q", got.code, got.stderr)
	}
}

// TestAssetsTruncatedEmitsGoodRecords checks that a broken-off scan still
// yields the hosts read so far, followed by the problem record and exit 1.
func TestAssetsTruncatedEmitsGoodRecords(t *testing.T) {
	scan, err := os.ReadFile("testdata/scans/assets.nessus")
	if err != nil {
		t.Fatal(err)
	}
	got := runInvoke(t, scan[:len(scan)-60], "assets")
	if got.code != 1 {
		t.Fatalf("exit = %d, want 1; stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stdout, `"kind":"host"`) {
		t.Errorf("no good records before the problem:\n%s", got.stdout)
	}
	last := strings.TrimSpace(got.stdout)
	if !strings.HasPrefix(last[strings.LastIndex(last, "\n")+1:], `{"kind":"problem"`) {
		t.Errorf("the problem record is not last:\n%s", last)
	}
}

// kindOfLine reads the kind member without a typed decode.
func kindOfLine(line string) string {
	const prefix = `{"kind":"`
	if !strings.HasPrefix(line, prefix) {
		return ""
	}
	rest := line[len(prefix):]
	return rest[:strings.IndexByte(rest, '"')]
}

// TestAssetsWarnings checks a contradiction that does not stop the output:
// the first hardware model is kept, and a warning problem record says so.
func TestAssetsWarnings(t *testing.T) {
	scan := `<?xml version="1.0" ?>
<NessusClientData_v2><Report name="warning"><ReportHost name="h.example.test"><HostProperties>
<tag name="host-ip">192.0.2.10</tag>
</HostProperties>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="24270" pluginName="WMI" pluginFamily="Windows">
<plugin_output>Computer Manufacturer : Example
Computer Model : Model One
</plugin_output></ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="35351" pluginName="DMI" pluginFamily="General">
<plugin_output>Manufacturer : Example
Product Name : Model Two
</plugin_output></ReportItem>
</ReportHost></Report></NessusClientData_v2>
`
	got := runInvoke(t, []byte(scan), "assets")
	if got.code != 0 {
		t.Fatalf("exit = %d, want 0; stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stdout, `"model":"Model One"`) || strings.Contains(got.stdout, `"model":"Model Two"`) {
		t.Errorf("the first model was not kept:\n%s", got.stdout)
	}
	if !strings.Contains(got.stdout, `"level":"warning"`) || !strings.Contains(got.stdout, "two hardware models") {
		t.Errorf("no warning problem record:\n%s", got.stdout)
	}
	if !strings.Contains(got.stderr, "warning: ") {
		t.Errorf("stderr = %q", got.stderr)
	}
}

// TestAssetsHostConflictIsAnError checks the case with no safe merge: one
// name at two addresses. The good host is still emitted; the second is not.
func TestAssetsHostConflictIsAnError(t *testing.T) {
	scan := `<?xml version="1.0" ?>
<NessusClientData_v2><Report name="conflict">
<ReportHost name="same.example.test"><HostProperties><tag name="host-ip">192.0.2.10</tag></HostProperties>
<ReportItem port="22" svc_name="ssh" protocol="tcp" severity="0" pluginID="11219" pluginName="scan" pluginFamily="Port scanners"/></ReportHost>
<ReportHost name="same.example.test"><HostProperties><tag name="host-ip">192.0.2.11</tag></HostProperties>
<ReportItem port="80" svc_name="www" protocol="tcp" severity="0" pluginID="11219" pluginName="scan" pluginFamily="Port scanners"/></ReportHost>
</Report></NessusClientData_v2>
`
	got := runInvoke(t, []byte(scan), "assets")
	if got.code != 1 {
		t.Fatalf("exit = %d, want 1; stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stderr, "two identities") || !strings.Contains(got.stdout, `"level":"error"`) {
		t.Errorf("conflict was not reported:\n%s\n%s", got.stdout, got.stderr)
	}
	if strings.Contains(got.stdout, `"port":80`) {
		t.Errorf("the refused host's service was emitted:\n%s", got.stdout)
	}
}
