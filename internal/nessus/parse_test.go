package nessus

import (
	"bytes"
	"strings"
	"testing"

	"github.com/astr4liteEx/scanparse/internal/diag"
)

type Collect struct {
	Noop
	ReportName *string
	Hosts      []string
	Items      []struct {
		Host string
		Item ReportItem
	}
	PolicyValue *Policy
}

func (c *Collect) Policy(p Policy) { c.PolicyValue = &p }
func (c *Collect) Report(name *string) {
	if name == nil {
		c.ReportName = nil
	} else {
		v := *name
		c.ReportName = &v
	}
}
func (c *Collect) Host(h *Host) {
	ip := "-"
	if v := h.IP(); v != nil {
		ip = *v
	}
	c.Hosts = append(c.Hosts, h.Name+"|"+ip)
}
func (c *Collect) Item(h *Host, it ReportItem) {
	c.Items = append(c.Items, struct {
		Host string
		Item ReportItem
	}{h.Name, it})
}

func run(xml string, opts Options) (Collect, bool, string) {
	var err bytes.Buffer
	c := Collect{}
	d := diag.New(&err)
	ok := Parse(strings.NewReader(xml), "t.nessus", opts, &c, d)
	return c, ok, err.String()
}

const scanXML = `<?xml version="1.0" ?>
<NessusClientData_v2>
<Policy><policyName>P &amp; Q</policyName><Preferences><ServerPreferences>
<preference><name>TARGET</name><value>10.0.0.1</value></preference>
</ServerPreferences><PluginsPreferences><item><pluginName>x</pluginName></item></PluginsPreferences></Preferences></Policy>
<Report name="Scan &amp; Co" xmlns:cm="http://www.nessus.org/cm">
<ReportHost name="web01"><HostProperties><tag name="host-ip">10.0.0.1</tag><tag name="os">linux</tag></HostProperties>
<ReportItem port="443" svc_name="www" protocol="tcp" severity="2" pluginID="57582" pluginName="SSL Self-Signed" pluginFamily="General">
<synopsis> trimmed </synopsis>
<cve>CVE-1</cve><cve>CVE-2</cve>
<see_also>https://a
https://b</see_also>
<plugin_output>
keep &lt;this&gt; &#x1b; <![CDATA[<raw>]]>
</plugin_output>
<cm:compliance-result>PASSED</cm:compliance-result>
</ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Scan Info" pluginFamily="Settings"/>
</ReportHost>
</Report>
</NessusClientData_v2>
`

func TestReadsHostsAndResults(t *testing.T) {
	c, ok, err := run(scanXML, Options{Output: true})
	if !ok || err != "" {
		t.Fatalf("ok=%v err=%q", ok, err)
	}
	if c.ReportName == nil || *c.ReportName != "Scan & Co" {
		t.Fatalf("report = %v", c.ReportName)
	}
	if len(c.Hosts) != 1 || c.Hosts[0] != "web01|10.0.0.1" {
		t.Fatalf("hosts = %v", c.Hosts)
	}
	if c.PolicyValue != nil {
		t.Fatal("policy is read unless asked for")
	}
	if len(c.Items) != 2 {
		t.Fatalf("items = %d", len(c.Items))
	}
	it := c.Items[0].Item
	if it.Port != 443 || it.Severity != 2 || it.PluginID != 57582 {
		t.Fatalf("item = %+v", it)
	}
	var elements []string
	for _, e := range it.Elements {
		elements = append(elements, e.Name+"="+strings.Join(e.Values, ","))
	}
	want := []string{"synopsis=trimmed", "cve=CVE-1,CVE-2", "see_also=https://a,https://b", "cm:compliance-result=PASSED"}
	if strings.Join(elements, "|") != strings.Join(want, "|") {
		t.Fatalf("elements = %v", elements)
	}
	if it.PluginOutput == nil || *it.PluginOutput != "\nkeep <this> \u001b <raw>\n" {
		t.Fatalf("plugin_output = %v", it.PluginOutput)
	}
	if len(c.Items[1].Item.Elements) != 0 {
		t.Fatalf("second item elements = %v", c.Items[1].Item.Elements)
	}
}

func TestReadsThePolicyWhenAsked(t *testing.T) {
	c, _, _ := run(scanXML, Options{ReadPolicy: true})
	if c.PolicyValue == nil {
		t.Fatal("no policy")
	}
	if c.PolicyValue.Name == nil || *c.PolicyValue.Name != "P & Q" {
		t.Fatalf("name = %v", c.PolicyValue.Name)
	}
	if len(c.PolicyValue.ServerPreferences) != 1 || c.PolicyValue.ServerPreferences[0] != (Property{"TARGET", "10.0.0.1"}) {
		t.Fatalf("prefs = %v", c.PolicyValue.ServerPreferences)
	}
}

func TestMinSeverityDropsResultsAndOutputIsOptIn(t *testing.T) {
	min := uint8(1)
	c, ok, _ := run(scanXML, Options{MinSeverity: &min})
	if !ok {
		t.Fatal("not ok")
	}
	if len(c.Items) != 1 {
		t.Fatalf("items = %d", len(c.Items))
	}
	if c.Items[0].Item.PluginOutput != nil {
		t.Fatal("output kept without asking")
	}
}

func TestRefusesDoctypeEntityAndWrongRoots(t *testing.T) {
	cases := []struct{ xml, want string }{
		{"<!DOCTYPE x><NessusClientData_v2/>", "refusing a DOCTYPE"},
		{"<!DOCTYPE x [<!ENTITY e \"boom\">]><NessusClientData_v2/>", "refusing an ENTITY"},
		{"<NessusClientData><Report/></NessusClientData>", "Nessus v1 format"},
		{"<html/>", "root element is <html>"},
		{"<NessusClientData_v2><Report>", "unexpected end of file"},
		{"<NessusClientData_v2></Report>", "broken XML"},
	}
	for _, c := range cases {
		_, ok, err := run(c.xml, Options{})
		if ok {
			t.Fatalf("%q: accepted", c.xml)
		}
		if !strings.Contains(err, c.want) {
			t.Fatalf("%q: %q", c.xml, err)
		}
	}
}

func TestAnUnknownEntityStopsTheFile(t *testing.T) {
	xml := `<NessusClientData_v2><Report><ReportHost name="h"><HostProperties><tag name="a">&nbsp;</tag></HostProperties></ReportHost></Report></NessusClientData_v2>`
	_, ok, err := run(xml, Options{})
	if ok {
		t.Fatal("accepted")
	}
	if !strings.Contains(err, "unknown entity &nbsp;") {
		t.Fatalf("err = %q", err)
	}
}

// The fast skip path for Policy and other unread elements must still check
// XML well-formedness the same way walking the events does.
func TestSkippedElementsAreStillChecked(t *testing.T) {
	cases := []struct{ name, xml, want string }{
		{"unclosed ref", `<NessusClientData_v2><Policy><item>a&b</item></Policy><Report/></NessusClientData_v2>`, "syntax error: unclosed entity reference"},
		{"mismatched end", `<NessusClientData_v2><Policy><item><x>a</y></item></Policy><Report/></NessusClientData_v2>`, "expected `</x>`, but `</y>` was found"},
		{"unclosed cdata", `<NessusClientData_v2><Policy><item><![CDATA[x</item></Policy><Report/></NessusClientData_v2>`, "CDATA not closed"},
		{"doctype", `<NessusClientData_v2><Policy><!DOCTYPE x><item/></Policy><Report/></NessusClientData_v2>`, "refusing a DOCTYPE"},
		{"eof", `<NessusClientData_v2><Policy><item>`, "unexpected end of file"},
	}
	for _, c := range cases {
		_, ok, err := run(c.xml, Options{})
		if ok {
			t.Fatalf("%s: accepted", c.name)
		}
		if !strings.Contains(err, c.want) {
			t.Fatalf("%s: %q", c.name, err)
		}
	}
	// A skipped element does not resolve references: an unknown one is fine.
	_, ok, err := run(`<NessusClientData_v2><Policy><item>a&nbsp;b</item></Policy><Report/></NessusClientData_v2>`, Options{})
	if !ok {
		t.Fatalf("unknown entity in a skipped element: %q", err)
	}
}

// The Rust unit test's XML lacks a </Report>; that exercises quick-xml's
// end-name check differently in its unit harness than through the command
// line. This port keeps the test's intent: one invalid Result is skipped and
// the next one still comes through.
func TestABadAttributeSkipsOneResultAndReadingGoesOn(t *testing.T) {
	xml := `<NessusClientData_v2><Report><ReportHost name="h">
<ReportItem port="x" svc_name="a" protocol="tcp" severity="0" pluginID="1" pluginName="n" pluginFamily="f"><synopsis>s</synopsis></ReportItem>
<ReportItem port="1" svc_name="a" protocol="tcp" severity="0" pluginID="2" pluginName="n" pluginFamily="f"/>
</ReportHost></Report></NessusClientData_v2>`
	c, ok, err := run(xml, Options{})
	if !ok {
		t.Fatalf("not ok: %q", err)
	}
	if !strings.Contains(err, `t.nessus:2: skipping a Result: port "x"`) {
		t.Fatalf("err = %q", err)
	}
	if len(c.Items) != 1 {
		t.Fatalf("items = %d", len(c.Items))
	}
}

func TestWarnsOnEmptyScansAndReplacements(t *testing.T) {
	_, ok, err := run("<NessusClientData_v2><Policy/></NessusClientData_v2>", Options{})
	if !ok {
		t.Fatal("not ok")
	}
	if !strings.Contains(err, "warning: empty scan: there is no Report") {
		t.Fatalf("err = %q", err)
	}
	xml := `<NessusClientData_v2><Report><ReportHost name="h"><HostProperties><tag name="a">x&#xD800;</tag></HostProperties></ReportHost></Report></NessusClientData_v2>`
	_, ok, err = run(xml, Options{})
	if !ok {
		t.Fatal("not ok")
	}
	if !strings.Contains(err, "replaced 1 character reference") {
		t.Fatalf("err = %q", err)
	}
}

// TestLargePluginOutputIsSkippedWhenOptedOut checks A5: --output off consumes
// the element without building its text, while the same reference checks run.
func TestLargePluginOutputIsSkippedWhenOptedOut(t *testing.T) {
	big := strings.Repeat("x", 4<<20)
	xml := `<NessusClientData_v2><Report><ReportHost name="h">` +
		`<ReportItem port="1" svc_name="a" protocol="tcp" severity="0" pluginID="1" pluginName="n" pluginFamily="f">` +
		`<plugin_output>` + big + `</plugin_output><synopsis>s</synopsis></ReportItem>` +
		`</ReportHost></Report></NessusClientData_v2>`
	c, ok, err := run(xml, Options{})
	if !ok || err != "" {
		t.Fatalf("opt-out: ok=%v err=%q", ok, err)
	}
	if len(c.Items) != 1 || c.Items[0].Item.PluginOutput != nil {
		t.Fatalf("opt-out kept output: %+v", c.Items)
	}
	if len(c.Items[0].Item.Elements) != 1 || c.Items[0].Item.Elements[0].Name != "synopsis" {
		t.Fatalf("opt-out elements = %+v", c.Items[0].Item.Elements)
	}
	c, ok, err = run(xml, Options{Output: true})
	if !ok || err != "" {
		t.Fatalf("output: ok=%v err=%q", ok, err)
	}
	if c.Items[0].Item.PluginOutput == nil || len(*c.Items[0].Item.PluginOutput) != len(big) {
		t.Fatalf("output length = %d, want %d", len(*c.Items[0].Item.PluginOutput), len(big))
	}

	bad := `<NessusClientData_v2><Report><ReportHost name="h">` +
		`<ReportItem port="1" svc_name="a" protocol="tcp" severity="0" pluginID="1" pluginName="n" pluginFamily="f">` +
		`<plugin_output>&nbsp;</plugin_output></ReportItem></Host></Report></NessusClientData_v2>`
	_, ok, err = run(bad, Options{})
	if ok || !strings.Contains(err, "unknown entity &nbsp;") {
		t.Fatalf("opt-out unknown entity: ok=%v err=%q", ok, err)
	}
}
