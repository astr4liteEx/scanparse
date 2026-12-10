package verbs

import (
	"bytes"
	"strings"
	"testing"

	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/jsonobj"
	"github.com/astr4liteEx/scanparse/internal/stream"
)

func testResult(t *testing.T, host, output string) *stream.Result {
	t.Helper()
	body := `{"kind":"nessus-result","schema_version":1,"scan":{"file":"f"},"host":{"name":"` + host + `"},
		"port":22,"protocol":"tcp","svc_name":"ssh","severity":1,"plugin_id":22869,"plugin_name":"n",
		"plugin_family":"f","elements":{"cve":["A"]},"plugin_output":"` + output + `"}`
	o, err := jsonobj.ParseObject([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	r, err := stream.Check(o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func testGroup(t *testing.T, hosts []struct {
	name string
	n    int
}) *itemGroup {
	t.Helper()
	g := newItemGroup(testResult(t, "x", ""))
	for _, h := range hosts {
		g.add(testResult(t, h.name, strings.Repeat("o", h.n)))
	}
	return g
}

func mustGet(o *jsonobj.Object, key string) jsonobj.Value {
	v, _ := o.Get(key)
	return v
}

func TestSplitsIntoPartsOfWholeHostsAndMergingThemRestoresTheItem(t *testing.T) {
	var err bytes.Buffer
	d := diag.New(&err)
	g := testGroup(t, []struct {
		name string
		n    int
	}{{"a", 300}, {"b", 300}, {"c", 300}})
	recs := itemRecords(g, 900, d)
	if d.Failed() {
		t.Fatal("unexpected error")
	}
	if len(recs) < 2 {
		t.Fatalf("records = %d, want several", len(recs))
	}
	var names []string
	for i, rec := range recs {
		if jsonobj.Size(rec) > 900 {
			t.Errorf("record %d is %d bytes", i, jsonobj.Size(rec))
		}
		part, _ := rec.Get("part")
		po, _ := jsonobj.AsObject(part)
		index, _ := jsonobj.AsUint(mustGet(po, "index"))
		count, _ := jsonobj.AsUint(mustGet(po, "count"))
		if index != uint64(i+1) || count != uint64(len(recs)) {
			t.Errorf("part %d/%d = %d/%d", i, len(recs), index, count)
		}
		hosts, _ := rec.Get("hosts")
		ha, _ := jsonobj.AsArray(hosts)
		for _, h := range ha {
			ho, _ := jsonobj.AsObject(h)
			host, _ := ho.Get("host")
			hh, _ := jsonobj.AsObject(host)
			name, _ := jsonobj.AsString(mustGet(hh, "name"))
			names = append(names, name)
		}
	}
	if strings.Join(names, ",") != "a,b,c" {
		t.Fatalf("hosts = %v", names)
	}
}

func TestAnItemThatFitsHasNoPart(t *testing.T) {
	d := diag.New(nil)
	recs := itemRecords(testGroup(t, []struct {
		name string
		n    int
	}{{"a", 10}}), stream.MaxLine, d)
	if len(recs) != 1 {
		t.Fatalf("records = %d", len(recs))
	}
	if _, ok := recs[0].Get("part"); ok {
		t.Fatal("part member on an Item that fits")
	}
}

func TestAHostTooBigAloneLosesItsOutputWithAnError(t *testing.T) {
	var err bytes.Buffer
	d := diag.New(&err)
	recs := itemRecords(testGroup(t, []struct {
		name string
		n    int
	}{{"a", 2000}, {"b", 10}}), 900, d)
	if !d.Failed() {
		t.Fatal("no error for a Host that cannot fit")
	}
	var endpoints []*jsonobj.Object
	for _, rec := range recs {
		hosts, _ := rec.Get("hosts")
		ha, _ := jsonobj.AsArray(hosts)
		for _, h := range ha {
			ho, _ := jsonobj.AsObject(h)
			eps, _ := ho.Get("endpoints")
			ea, _ := jsonobj.AsArray(eps)
			for _, e := range ea {
				eo, _ := jsonobj.AsObject(e)
				endpoints = append(endpoints, eo)
			}
		}
	}
	if len(endpoints) != 2 {
		t.Fatalf("endpoints = %d", len(endpoints))
	}
	if _, ok := endpoints[0].Get("plugin_output"); ok {
		t.Error("first endpoint kept its output")
	}
	if _, ok := endpoints[1].Get("plugin_output"); !ok {
		t.Error("second endpoint lost its output")
	}
	if !strings.Contains(err.String(), "Nessus plugin 22869") {
		t.Errorf("stderr = %q", err.String())
	}
}
