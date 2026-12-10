package assets

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/nessus"
)

// collect parses one scan and returns the collector, reporting the first
// error a host refused.
type collecting struct {
	nessus.Noop
	c    *Collector
	errs []string
}

func (v *collecting) Report(name *string) { v.c.SetReport(name) }

func (v *collecting) Host(h *nessus.Host) {
	if err := v.c.AddHost(h); err != nil {
		v.errs = append(v.errs, err.Error())
	}
}

func (v *collecting) Item(_ *nessus.Host, it nessus.ReportItem) { v.c.AddItem(it) }

func parse(t *testing.T, path string) *Collector { return parseWith(t, path, false) }

func parseWith(t *testing.T, path string, packages bool) *Collector {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c := New(path)
	c.Packages = packages
	v := &collecting{c: c}
	if !nessus.Parse(f, path, nessus.Options{Output: true}, v, diag.New(io.Discard)) {
		t.Fatal("the fixture did not parse")
	}
	if len(v.errs) > 0 {
		t.Fatalf("hosts refused: %v", v.errs)
	}
	return c
}

func text(t *testing.T, records []record.Record) string {
	t.Helper()
	var b bytes.Buffer
	for _, rec := range records {
		if err := record.Emit(&b, rec); err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

// TestExample fixes the mapping of the reference snapshot's hand-written
// scan: every host, component and service, in a stable order.
func TestExample(t *testing.T) {
	c := parse(t, "../../testdata/scans/assets.nessus")
	got := text(t, c.Records())
	b, err := os.ReadFile("../../testdata/golden/assets.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var want, problems string
	for _, line := range strings.SplitAfter(string(b), "\n") {
		if strings.HasPrefix(line, `{"kind":"problem"`) {
			problems += line
			continue
		}
		want += line
	}
	if got != want {
		t.Errorf("assets differ\n--- got\n%s\n--- want\n%s", got, want)
	}
	if !strings.Contains(problems, `"level":"warning"`) || !strings.Contains(problems, "cannot be identified") {
		t.Errorf("the inconclusive OS was not warned about: %q", problems)
	}
}

// TestPackages keeps the package lists only when asked, and names the
// manager and architecture.
func TestPackages(t *testing.T) {
	for _, rec := range parse(t, "../../testdata/scans/assets.nessus").Records() {
		if sw, ok := rec.(record.Component); ok && sw.Package != nil {
			t.Fatalf("a package appeared without --packages: %+v", sw)
		}
	}
	var packages []record.Component
	for _, rec := range parseWith(t, "../../testdata/scans/assets.nessus", true).Records() {
		if sw, ok := rec.(record.Component); ok && sw.Package != nil {
			packages = append(packages, sw)
		}
	}
	if len(packages) != 2 {
		t.Fatalf("packages = %d, want 2", len(packages))
	}
	if packages[0].Product != "acl" || packages[0].Version != "2.2.53-10" ||
		packages[0].Package.Manager != "dpkg" || packages[0].Package.Architecture != "amd64" {
		t.Errorf("first package = %+v", packages[0])
	}
	if packages[1].Product != "libexample1" || packages[1].Version != "1.0-1" {
		t.Errorf("second package = %+v", packages[1])
	}
}

func props(values ...string) []nessus.Property {
	var out []nessus.Property
	for i := 0; i+1 < len(values); i += 2 {
		out = append(out, nessus.Property{Name: values[i], Value: values[i+1]})
	}
	return out
}

func item(plugin uint64, port uint16, protocol, svc string, output string) nessus.ReportItem {
	it := nessus.ReportItem{
		Port: port, Protocol: protocol, SvcName: svc, PluginID: plugin,
		PluginName: "test", PluginFamily: "test",
	}
	if output != "" {
		it.PluginOutput = &output
	}
	return it
}

func cpeItem(plugin uint64, port uint16, protocol, svc, cpe string, output string) nessus.ReportItem {
	it := item(plugin, port, protocol, svc, output)
	it.Elements = []nessus.Element{{Name: "cpe", Values: []string{cpe}}}
	return it
}

// TestDeterministic applies the same records in another order. The catalog
// must not depend on which host or result came first.
func TestDeterministic(t *testing.T) {
	hostA := &nessus.Host{Name: "a.example.test", Properties: props("host-ip", "192.0.2.10", "host-fqdn", "a.example.test")}
	hostB := &nessus.Host{Name: "192.0.2.20", Properties: props("host-ip", "192.0.2.20")}
	itemsA := []nessus.ReportItem{
		item(22964, 80, "tcp", "www", ""),
		cpeItem(45590, 0, "tcp", "general", "cpe:/a:apache:http_server:2.4.54", "cpe:/a:apache:http_server:2.4.54 -> Apache HTTP Server"),
		item(11219, 22, "tcp", "", "Port 22/tcp was found to be open"),
	}
	itemsB := []nessus.ReportItem{
		item(11219, 443, "tcp", "www", "Port 443/tcp was found to be open"),
	}

	one := New("one.nessus")
	for _, step := range []struct {
		h     *nessus.Host
		items []nessus.ReportItem
	}{{hostA, itemsA}, {hostB, itemsB}} {
		if err := one.AddHost(step.h); err != nil {
			t.Fatal(err)
		}
		for _, it := range step.items {
			one.AddItem(it)
		}
	}

	two := New("one.nessus")
	for _, step := range []struct {
		h     *nessus.Host
		items []nessus.ReportItem
	}{{hostB, itemsB}, {hostA, []nessus.ReportItem{itemsA[2], itemsA[1], itemsA[0]}}} {
		if err := two.AddHost(step.h); err != nil {
			t.Fatal(err)
		}
		for _, it := range step.items {
			two.AddItem(it)
		}
	}

	if a, b := text(t, one.Records()), text(t, two.Records()); a != b {
		t.Errorf("the order of the scan changed the records\n--- one\n%s\n--- two\n%s", a, b)
	}
}

// TestRepeatedHostIsMerged checks the snapshot's rule: one address scanned
// under two names is one machine, with both names.
func TestRepeatedHostIsMerged(t *testing.T) {
	c := New("scan.nessus")
	first := &nessus.Host{Name: "a.example.test", Properties: props("host-ip", "192.0.2.10", "host-fqdn", "a.example.test")}
	second := &nessus.Host{Name: "b.example.test", Properties: props("host-ip", "192.0.2.10", "host-fqdn", "b.example.test")}
	for _, h := range []*nessus.Host{first, second} {
		if err := c.AddHost(h); err != nil {
			t.Fatal(err)
		}
		c.AddItem(item(11219, 443, "tcp", "www", ""))
	}
	c.AddItem(item(11219, 22, "tcp", "ssh", ""))
	records := c.Records()
	hosts := 0
	for _, rec := range records {
		if h, ok := rec.(record.Host); ok {
			hosts++
			if h.Hostname != "a.example.test" || len(h.Aliases) != 1 || h.Aliases[0] != "b.example.test" {
				t.Errorf("merged host = %+v", h)
			}
		}
	}
	if hosts != 1 {
		t.Fatalf("hosts = %d, want 1", hosts)
	}
	var ports []int
	for _, rec := range records {
		if s, ok := rec.(record.Service); ok {
			ports = append(ports, s.Port)
		}
	}
	if len(ports) != 2 || ports[0] != 22 || ports[1] != 443 {
		t.Errorf("services = %v, want 22 and 443 once each", ports)
	}
}

// TestConflictingNameIsRefused checks the one case with no safe merge: one
// name pointing at two addresses in one scan.
func TestConflictingNameIsRefused(t *testing.T) {
	c := New("scan.nessus")
	first := &nessus.Host{Name: "same.example.test", Properties: props("host-ip", "192.0.2.10")}
	second := &nessus.Host{Name: "same.example.test", Properties: props("host-ip", "192.0.2.11")}
	if err := c.AddHost(first); err != nil {
		t.Fatal(err)
	}
	c.AddItem(item(11219, 22, "tcp", "ssh", ""))
	if err := c.AddHost(second); err == nil || !strings.Contains(err.Error(), "two identities") {
		t.Fatalf("conflict error = %v", err)
	}
	c.AddItem(item(11219, 80, "tcp", "www", ""))
	records := c.Records()
	hosts, services := 0, 0
	for _, rec := range records {
		switch rec.(type) {
		case record.Host:
			hosts++
		case record.Service:
			services++
		}
	}
	if hosts != 1 || services != 1 {
		t.Errorf("hosts = %d, services = %d; the refused host's results must not join the first", hosts, services)
	}
}

// TestIncompleteHosts covers what a scan may leave out.
func TestIncompleteHosts(t *testing.T) {
	c := New("scan.nessus")
	if err := c.AddHost(&nessus.Host{}); err == nil {
		t.Error("a host with no identity was accepted")
	}
	c.AddItem(item(11219, 22, "tcp", "ssh", ""))

	named := &nessus.Host{Name: "named.example.test"}
	if err := c.AddHost(named); err != nil {
		t.Fatal(err)
	}
	c.AddItem(item(11219, 0, "tcp", "", ""))
	c.AddItem(item(11219, 161, "sctp", "snmp", ""))

	byMAC := &nessus.Host{Properties: props("mac-address", "00:00:5e:00:53:10")}
	if err := c.AddHost(byMAC); err != nil {
		t.Fatal(err)
	}

	host := recordsByKind{}
	for _, rec := range c.Records() {
		host[rec.RecordKind()]++
	}
	if host["host"] != 2 {
		t.Errorf("hosts = %d, want 2 (the refused one produced none)", host["host"])
	}
	if host["service"] != 0 {
		t.Errorf("services = %d, want 0: port 0 and sctp are not services", host["service"])
	}
	if got := text(t, c.Records()); !strings.Contains(got, `"macs":["00:00:5e:00:53:10"]`) {
		t.Errorf("MAC-only host was not linked by MAC:\n%s", got)
	}
}

type recordsByKind map[string]int

// TestDuplicateResults checks that a repeated result is still one component
// and one service.
func TestDuplicateResults(t *testing.T) {
	c := New("scan.nessus")
	h := &nessus.Host{Name: "h.example.test", Properties: props("host-ip", "192.0.2.10", "host-fqdn", "h.example.test")}
	if err := c.AddHost(h); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		c.AddItem(cpeItem(45590, 443, "tcp", "www", "cpe:/a:nginx:nginx:1.24.0", "cpe:/a:nginx:nginx:1.24.0 -> nginx"))
		c.AddItem(item(22964, 443, "tcp", "www", ""))
	}
	count := recordsByKind{}
	for _, rec := range c.Records() {
		count[rec.RecordKind()]++
	}
	if count["component"] != 1 || count["service"] != 1 {
		t.Errorf("components = %d, services = %d, want 1 each", count["component"], count["service"])
	}
}

// TestNoOutputStillYieldsHostAndServices checks a scan exported without
// plugin output: less is known, but what is there is still emitted.
func TestNoOutputStillYieldsHostAndServices(t *testing.T) {
	c := New("scan.nessus")
	h := &nessus.Host{Name: "h.example.test", Properties: props("host-ip", "192.0.2.10")}
	if err := c.AddHost(h); err != nil {
		t.Fatal(err)
	}
	c.AddItem(item(11219, 443, "tcp", "www", ""))
	count := recordsByKind{}
	for _, rec := range c.Records() {
		count[rec.RecordKind()]++
	}
	if count["host"] != 1 || count["service"] != 1 || count["component"] != 0 {
		t.Errorf("records = %v, want host, service and no component", count)
	}
}
