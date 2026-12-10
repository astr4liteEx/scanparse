package shared

import (
	"testing"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/jsonobj"
	"github.com/astr4liteEx/scanparse/internal/nessus"
)

func TestFromResultMapsSharedMembers(t *testing.T) {
	out := "seen"
	it := nessus.ReportItem{
		Port: 443, Protocol: "tcp", Severity: 3, PluginID: 57582,
		PluginName: "SSL Self-Signed Certificate", PluginFamily: "General",
		Elements: []nessus.Element{
			{Name: "cve", Values: []string{"CVE-2026-0002", "CVE-2026-0001", "CVE-2026-0002"}},
			{Name: "cwe", Values: []string{"CWE-295"}},
			{Name: "cvss3_base_score", Values: []string{"7.5"}},
			{Name: "cvss3_vector", Values: []string{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}},
		},
		PluginOutput: &out,
	}
	scan := jsonobj.Of(jsonobj.Member{Key: "file", Value: jsonobj.Str("scan.nessus")})
	host := jsonobj.Of(
		jsonobj.Member{Key: "name", Value: jsonobj.Str("192.0.2.10")},
		jsonobj.Member{Key: "ip", Value: jsonobj.Str("192.0.2.10")},
		jsonobj.Member{Key: "fqdn", Value: jsonobj.Str("web.example.test")},
	)
	o := FromResult(scan, host, it, true)
	if o.Scanner != "nessus" || o.CheckID != "57582" || o.Title != it.PluginName {
		t.Errorf("identity = %+v", o)
	}
	if o.Target.Host != "web.example.test" || o.Target.IP != "192.0.2.10" ||
		o.Target.Port != 443 || o.Target.Protocol != record.ProtocolTCP {
		t.Errorf("target = %+v", o.Target)
	}
	if o.Severity != record.SeverityHigh {
		t.Errorf("severity = %q", o.Severity)
	}
	if len(o.CVE) != 2 || o.CVE[0] != "CVE-2026-0002" || o.CVE[1] != "CVE-2026-0001" {
		t.Errorf("cve = %v", o.CVE)
	}
	if len(o.CWE) != 1 || o.CWE[0] != "CWE-295" {
		t.Errorf("cwe = %v", o.CWE)
	}
	if o.CVSS == nil || o.CVSS.Score == nil || *o.CVSS.Score != 7.5 || o.CVSS.Vector == "" {
		t.Errorf("cvss = %+v", o.CVSS)
	}
	if o.Evidence != "seen" {
		t.Errorf("evidence = %q", o.Evidence)
	}
	if got := ScanOf(o); got == (jsonobj.Null{}) {
		t.Error("scan member is missing")
	}
	if err := Validate(o); err != nil {
		t.Errorf("Validate: %v", err)
	}
}

func TestFromResultDropsPortZeroAndUnsupportedProtocol(t *testing.T) {
	it := nessus.ReportItem{Port: 0, Protocol: "icmp", Severity: 0, PluginID: 19506, PluginName: "n"}
	host := jsonobj.Of(jsonobj.Member{Key: "name", Value: jsonobj.Str("agent")})
	o := FromResult(jsonobj.New(), host, it, false)
	if o.Target.Port != 0 || o.Target.Protocol != "" {
		t.Errorf("target = %+v, want no port and no protocol", o.Target)
	}
	if o.Target.Host != "agent" || o.Severity != record.SeverityInfo {
		t.Errorf("observation = %+v", o)
	}
}

func TestFromRawAndToRawKeepTheKey(t *testing.T) {
	raw, err := jsonobj.ParseObject([]byte(`{
		"kind":"nessus-result","schema_version":1,
		"scan":{"file":"f","name":"n"},
		"host":{"name":"192.0.2.1","ip":"192.0.2.1","fqdn":"a.example.test"},
		"port":8443,"protocol":"tcp","svc_name":"https","severity":4,
		"plugin_id":201010,"plugin_name":"Fixture","plugin_family":"General",
		"elements":{"cve":["CVE-1"],"cvss_base_score":["9.8"]},
		"plugin_output":"evidence"}`))
	if err != nil {
		t.Fatal(err)
	}
	o, err := FromRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	if o.CheckID != "201010" || o.Severity != record.SeverityCritical ||
		o.Target.Host != "a.example.test" || o.Target.Port != 8443 {
		t.Errorf("observation = %+v", o)
	}
	back, err := ToRaw(o, "fallback")
	if err != nil {
		t.Fatal(err)
	}
	if got := stringMember(back, "plugin_name"); got != "Fixture" {
		t.Errorf("plugin_name = %q", got)
	}
	if got := uintMember(back, "plugin_id"); got != 201010 {
		t.Errorf("plugin_id = %d", got)
	}
	if got := uintMember(back, "port"); got != 8443 {
		t.Errorf("port = %d", got)
	}
	if host, _ := objectMember(back, "host"); stringMember(host, "fqdn") != "a.example.test" {
		t.Errorf("host = %v", host)
	}
}

func TestValidateRefusesUnusableObservations(t *testing.T) {
	base := func() *record.Observation {
		return &record.Observation{
			Scanner: "nessus", CheckID: "1", Title: "t",
			Target: record.ObservationTarget{Host: "h"},
		}
	}
	for name, change := range map[string]func(*record.Observation){
		"no scanner": func(o *record.Observation) { o.Scanner = "" },
		"uppercase":  func(o *record.Observation) { o.Scanner = "Nessus" },
		"no check":   func(o *record.Observation) { o.CheckID = "" },
		"no title":   func(o *record.Observation) { o.Title = "" },
		"no host":    func(o *record.Observation) { o.Target.Host = "" },
		"port":       func(o *record.Observation) { o.Target.Port = 70000 },
		"protocol":   func(o *record.Observation) { o.Target.Protocol = "icmp" },
		"severity":   func(o *record.Observation) { o.Severity = "urgent" },
	} {
		o := base()
		change(o)
		if err := Validate(o); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
