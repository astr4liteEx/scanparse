package nmap

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"

	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/diag"
)

const basicFixture = "../../testdata/scans/nmap-basic.xml"

func parseFile(t *testing.T, path string) ([]*Host, string, bool) {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return parseBytes(t, src)
}

func parseBytes(t *testing.T, src []byte) ([]*Host, string, bool) {
	t.Helper()
	var errBuf bytes.Buffer
	var hosts []*Host
	d := diag.New(&errBuf)
	ok := Parse(bytes.NewReader(src), "scan.xml", d, func(h *Host) bool {
		hosts = append(hosts, h)
		return true
	})
	return hosts, errBuf.String(), ok
}

func TestParseBasic(t *testing.T) {
	hosts, errText, ok := parseFile(t, basicFixture)
	if !ok {
		t.Fatalf("Parse failed: %s", errText)
	}
	if len(hosts) != 2 {
		t.Fatalf("hosts = %d, want 2 (the down host is skipped): %s", len(hosts), errText)
	}
	web := hosts[0]
	if web.State != "up" || web.HostnameValue() != "web.example.test" || web.PrimaryIP() != "192.0.2.10" {
		t.Errorf("first host = state %q, name %q, ip %q", web.State, web.HostnameValue(), web.PrimaryIP())
	}
	if got := web.Aliases(); !reflect.DeepEqual(got, []string{"www.example.test"}) {
		t.Errorf("aliases = %v", got)
	}
	if got := web.ObservedAt(); got != "2023-11-14T22:13:32Z" {
		t.Errorf("observed_at = %q, want the host end time", got)
	}
	if len(web.Ports) != 4 {
		t.Fatalf("web ports = %d, want 4", len(web.Ports))
	}
	if got := len(web.Scripts); got != 1 || web.Scripts[0].ID != "smb-os-discovery" {
		t.Errorf("host scripts = %+v", web.Scripts)
	}
	if len(web.OSMatches) != 2 || web.OSMatches[0].Name != "Linux 5.4 - 5.15" {
		t.Errorf("OS matches = %+v", web.OSMatches)
	}
	if len(web.OSMatches[0].Classes) != 1 || web.OSMatches[0].Classes[0].CPEs[0] != "cpe:/o:linux:linux_kernel:5" {
		t.Errorf("OS classes = %+v", web.OSMatches[0].Classes)
	}
}

func TestAssetRecordsAreDeterministic(t *testing.T) {
	hosts, errText, ok := parseFile(t, basicFixture)
	if !ok {
		t.Fatalf("Parse failed: %s", errText)
	}
	first := AssetRecords(hosts)
	reversed := []*Host{hosts[1], hosts[0]}
	second := AssetRecords(reversed)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("asset records depend on host order:\nfirst=%+v\nsecond=%+v", first, second)
	}
	// db.example.test sorts before web.example.test, whatever the XML order.
	var kinds []string
	for _, rec := range first {
		kinds = append(kinds, rec.RecordKind())
	}
	wantKinds := []string{"host", "component", "service", "service", "host", "component", "service", "service", "service"}
	if !reflect.DeepEqual(kinds, wantKinds) {
		t.Errorf("kinds = %v, want %v", kinds, wantKinds)
	}
	h := first[0].(ckrecord.Host)
	if h.Hostname != "db.example.test" || h.Scanner != "nmap" || h.ObservedAt == "" {
		t.Errorf("first host = %+v", h)
	}
	last := first[len(first)-1].(ckrecord.Service)
	if last.Port != 80 || last.Protocol != ckrecord.ProtocolTCP || last.Name != "http" {
		t.Errorf("last service = %+v", last)
	}
}

func TestObservationsCarryProvenanceAndEvidence(t *testing.T) {
	hosts, errText, ok := parseFile(t, basicFixture)
	if !ok {
		t.Fatalf("Parse failed: %s", errText)
	}
	without := hosts[0].Observations("scan.xml", false)
	if len(without) != 3 {
		t.Fatalf("observations = %d, want 3", len(without))
	}
	first := without[0]
	if first.Scanner != "nmap" || first.CheckID != "smb-os-discovery" || first.Title != "smb-os-discovery" {
		t.Errorf("observation = %+v", first)
	}
	if first.Target.Host != "web.example.test" || first.Target.IP != "192.0.2.10" || first.Target.Port != 0 {
		t.Errorf("target = %+v", first.Target)
	}
	if first.Evidence != "" {
		t.Errorf("evidence kept without output: %q", first.Evidence)
	}
	with := hosts[0].Observations("scan.xml", true)
	if with[0].Evidence != "OS: Linux 5.4" {
		t.Errorf("evidence = %q", with[0].Evidence)
	}
	if with[1].Target.Port != 22 || with[1].Target.Protocol != ckrecord.ProtocolTCP {
		t.Errorf("port target = %+v", with[1].Target)
	}
	if raw, ok := with[1].Extra["scan"]; !ok || !strings.Contains(string(raw), `"file":"scan.xml"`) {
		t.Errorf("scan member = %s", raw)
	}
}

func TestTruncatedScanKeepsCompleteHosts(t *testing.T) {
	src, err := os.ReadFile(basicFixture)
	if err != nil {
		t.Fatal(err)
	}
	cut := bytes.Index(src, []byte(`<host starttime="1700000013"`)) + 80
	if cut <= 0 || cut >= len(src) {
		t.Fatal("fixture no longer has the second host")
	}
	hosts, errText, ok := parseBytes(t, src[:cut])
	if ok {
		t.Fatal("Parse accepted a truncated scan")
	}
	if len(hosts) != 1 || hosts[0].HostnameValue() != "web.example.test" {
		t.Errorf("hosts before the truncation = %v", hostNames(hosts))
	}
	for _, want := range []string{"broken XML", "unexpected EOF"} {
		if !strings.Contains(errText, want) {
			t.Errorf("stderr %q is missing %q", errText, want)
		}
	}
}

func TestMalformedValuesAreProblemsNotStops(t *testing.T) {
	hosts, errText, ok := parseFile(t, "../../testdata/scans/nmap-edge.xml")
	if !ok {
		t.Fatalf("Parse stopped on recoverable values: %s", errText)
	}
	if len(hosts) != 2 {
		t.Fatalf("hosts = %d, want 2: %s", len(hosts), errText)
	}
	// Mapping warnings are discovered while building assets, as a command
	// would do before it emits anything.
	records := AssetRecords(hosts)
	var mappingWarnings []string
	for _, h := range hosts {
		mappingWarnings = append(mappingWarnings, h.Warnings...)
	}
	errText += strings.Join(mappingWarnings, "\n")
	for _, want := range []string{
		`portid "not-a-number" is not 1-65535`,
		"skipping a script with no id",
		"has no name or address",
		"port 8443/tcp is reported twice",
	} {
		if !strings.Contains(errText, want) {
			t.Errorf("stderr %q is missing %q", errText, want)
		}
	}
	for _, rec := range records {
		if svc, ok := rec.(ckrecord.Service); ok {
			if svc.Port == 3868 {
				t.Errorf("sctp port became a shared service: %+v", svc)
			}
			if svc.Port == 8443 && svc.Product == "Other" {
				t.Errorf("later duplicate service won: %+v", svc)
			}
		}
	}
}

func TestEntityDeclarationIsRefused(t *testing.T) {
	hosts, errText, ok := parseFile(t, "../../testdata/scans/nmap-entity.xml")
	if ok || len(hosts) != 0 {
		t.Fatalf("entity DTD accepted: ok=%v hosts=%v", ok, hostNames(hosts))
	}
	if !strings.Contains(errText, "refusing an ENTITY declaration") {
		t.Errorf("stderr = %q", errText)
	}
}

func TestWrongRootIsReported(t *testing.T) {
	_, errText, ok := parseBytes(t, []byte(`<notnmap/>`))
	if ok {
		t.Fatal("wrong root accepted")
	}
	if !strings.Contains(errText, "not an nmap scan: the root element is <notnmap>") {
		t.Errorf("stderr = %q", errText)
	}
}

func TestHostWithoutIdentityIsSkipped(t *testing.T) {
	hosts, errText, ok := parseBytes(t, []byte(`<nmaprun><host><status state="up"/></host></nmaprun>`))
	if !ok {
		t.Fatalf("Parse failed: %s", errText)
	}
	if len(hosts) != 0 || !strings.Contains(errText, "skipping a host: it has no address, name or MAC") {
		t.Errorf("hosts = %v, stderr = %q", hostNames(hosts), errText)
	}
}

func TestInvalidUTF8IsReplaced(t *testing.T) {
	src := []byte("<nmaprun><host><status state=\"up\"/><address addr=\"192.0.2.15\" addrtype=\"ipv4\"/><hostscript><script id=\"bad\" output=\"")
	src = append(src, 0xff)
	src = append(src, []byte("\"/></hostscript></host></nmaprun>")...)
	hosts, errText, ok := parseBytes(t, src)
	if !ok || len(hosts) != 1 {
		t.Fatalf("hosts = %v, ok = %v, stderr = %q", hostNames(hosts), ok, errText)
	}
	if !strings.Contains(errText, "replaced 1 invalid UTF-8 sequence") {
		t.Errorf("stderr = %q", errText)
	}
	obs := hosts[0].Observations("x", true)
	if len(obs) != 1 || !strings.Contains(obs[0].Evidence, "\uFFFD") {
		t.Errorf("observations = %+v", obs)
	}
}

func hostNames(hosts []*Host) []string {
	var out []string
	for _, h := range hosts {
		out = append(out, h.BestName())
	}
	return out
}
