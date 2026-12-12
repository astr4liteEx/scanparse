package pack

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/astr4liteEx/scanparse/internal/diag"
)

func emitMapping(t *testing.T, p *Pack, input string) (string, []diag.Problem) {
	t.Helper()
	var out bytes.Buffer
	d := diag.New(&bytes.Buffer{})
	p.EmitStream(&out, "input", strings.NewReader(input), d)
	return out.String(), d.Problems()
}

func TestProofPackMatchesGolden(t *testing.T) {
	p, err := Load("../../testdata/scanners/acme/pack.yaml")
	if err != nil {
		t.Fatal(err)
	}
	golden, err := readJSONLines("../../testdata/scanners/acme/fixtures/basic.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	input, err := readFile("../../testdata/scanners/acme/fixtures/basic.xml")
	if err != nil {
		t.Fatal(err)
	}
	out, problems := emitMapping(t, p, input)
	if len(problems) != 0 {
		t.Fatalf("problems = %+v", problems)
	}
	got, _ := parseJSONLines([]byte(out))
	if !sameSequence(got, golden) {
		t.Fatalf("records differ\n got: %s", out)
	}
	if len(got) != 2 {
		t.Fatalf("got %d records", len(got))
	}
}

func readFile(path string) (string, error) {
	b, err := osReadFile(path)
	return string(b), err
}

func TestJSONMapping(t *testing.T) {
	yaml := `schema_version: 1
id: orbit
version: 1.0.0
name: Orbit export
description: An invented JSON export.
maintainer: Orbit docs
license: Apache-2.0
input: json
detect:
  - json:
      keys: [format]
capabilities:
  stream: true
mapping:
  stream:
    - kind: observation
      foreach: /findings/*
      members:
        check_id: {path: /id}
        title: {path: /title}
        target.host: {path: /host}
        target.port: {path: /port, type: integer}
fixtures:
  - name: basic
    input: fixtures/in.json
    records: fixtures/out.jsonl
`
	dir := writeBundle(t, map[string]string{
		"pack.yaml": yaml, "fixtures/in.json": `{"format":"orbit/export","findings":[{"id":"O-1","title":"Example","host":"h.example.test","port":"8443"}]}`,
		"fixtures/out.jsonl": "",
	})
	p, err := Load(filepath.Join(dir, "pack.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	out, problems := emitMapping(t, p, `{"format":"orbit/export","findings":[{"id":"O-1","title":"Example","host":"h.example.test","port":"8443"}]}`)
	if len(problems) != 0 {
		t.Fatalf("problems = %+v", problems)
	}
	recs, _ := parseJSONLines([]byte(out))
	if len(recs) != 1 {
		t.Fatalf("records = %d", len(recs))
	}
	target := recs[0].(map[string]any)["target"].(map[string]any)
	if target["port"] != jsonNumber("8443") {
		t.Fatalf("port = %#v", target["port"])
	}
}

func TestCSVMappingQuotingAndTypes(t *testing.T) {
	yaml := `schema_version: 1
id: grid
version: 1.0.0
name: Grid export
description: An invented CSV export.
maintainer: Grid docs
license: Apache-2.0
input: csv
detect:
  - csv:
      header: [id, title, host, port]
capabilities:
  stream: true
mapping:
  stream:
    - kind: observation
      foreach: rows
      members:
        check_id: {path: id}
        title: {path: title, trim: true}
        target.host: {path: host}
        target.port: {path: port, type: integer}
        target.protocol: {value: tcp}
fixtures:
  - name: basic
    input: fixtures/in.csv
    records: fixtures/out.jsonl
`
	input := "id,title,host,port\nG-1,\"Two, words\",h.example.test,443\n"
	dir := writeBundle(t, map[string]string{
		"pack.yaml": yaml, "fixtures/in.csv": input, "fixtures/out.jsonl": "",
	})
	p, err := Load(filepath.Join(dir, "pack.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	out, problems := emitMapping(t, p, input)
	if len(problems) != 0 {
		t.Fatalf("problems = %+v", problems)
	}
	recs, _ := parseJSONLines([]byte(out))
	if len(recs) != 1 || recs[0].(map[string]any)["title"] != "Two, words" {
		t.Fatalf("records = %s", out)
	}
}

func TestValueModifiersAndDroppedRecord(t *testing.T) {
	yaml := `schema_version: 1
id: pulse
version: 1.0.0
name: Pulse export
description: An invented JSONL export.
maintainer: Pulse docs
license: Apache-2.0
input: jsonl
detect:
  - json:
      keys: [stream]
capabilities:
  stream: true
mapping:
  stream:
    - kind: observation
      members:
        check_id: {path: /id}
        title: {path: /title, trim: true, lowercase: true}
        target.host: {path: /host}
        severity: {path: /sev, values: {"1": low, "2": medium}, default: info}
        cve: {path: /cves, many: true}
        evidence: {path: /note, split: ",", optional: true}
fixtures:
  - name: basic
    input: fixtures/in.jsonl
    records: fixtures/out.jsonl
`
	input := `{"stream":"pulse","id":"P-1","title":"  MIXED Case  ","host":"h.example.test","sev":"9","cves":["a","a","b"],"note":"x, y,,z"}
{"stream":"pulse","id":"P-2","host":"h.example.test"}
`
	dir := writeBundle(t, map[string]string{
		"pack.yaml": yaml, "fixtures/in.jsonl": input, "fixtures/out.jsonl": "",
	})
	p, err := Load(filepath.Join(dir, "pack.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	out, problems := emitMapping(t, p, input)
	if len(problems) != 1 {
		t.Fatalf("problems = %+v", problems)
	}
	recs, _ := parseJSONLines([]byte(out))
	if len(recs) != 1 {
		t.Fatalf("records = %d", len(recs))
	}
	rec := recs[0].(map[string]any)
	if rec["title"] != "mixed case" || rec["severity"] != "info" {
		t.Fatalf("record = %#v", rec)
	}
	cve := rec["cve"].([]any)
	if len(cve) != 2 {
		t.Fatalf("cve = %#v", cve)
	}
	evidence := rec["evidence"].([]any)
	if len(evidence) != 3 {
		t.Fatalf("evidence = %#v", evidence)
	}
}

func TestLargeJSONLStreams(t *testing.T) {
	yaml := `schema_version: 1
id: pulse
version: 1.0.0
name: Pulse export
description: An invented JSONL export.
maintainer: Pulse docs
license: Apache-2.0
input: jsonl
detect:
  - json:
      keys: [stream]
capabilities:
  stream: true
mapping:
  stream:
    - kind: observation
      members:
        check_id: {path: /id}
        title: {path: /title}
        target.host: {path: /host}
fixtures:
  - name: basic
    input: fixtures/in.jsonl
    records: fixtures/out.jsonl
`
	dir := writeBundle(t, map[string]string{
		"pack.yaml": yaml, "fixtures/in.jsonl": "{}\n", "fixtures/out.jsonl": "",
	})
	p, err := Load(filepath.Join(dir, "pack.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var input strings.Builder
	const n = 20000
	for i := 0; i < n; i++ {
		fmt.Fprintf(&input, "{\"stream\":\"pulse\",\"id\":\"P-%d\",\"title\":\"Finding\",\"host\":\"h%d.example.test\"}\n", i, i)
	}
	out, problems := emitMapping(t, p, input.String())
	if len(problems) != 0 {
		t.Fatalf("problems = %+v", problems)
	}
	recs, _ := parseJSONLines([]byte(out))
	if len(recs) != n {
		t.Fatalf("records = %d, want %d", len(recs), n)
	}
}

func TestXMLRejectsDTD(t *testing.T) {
	p, err := Load("../../testdata/scanners/acme/pack.yaml")
	if err != nil {
		t.Fatal(err)
	}
	out, problems := emitMapping(t, p, `<!DOCTYPE AcmeScan [<!ENTITY x "y">]><AcmeScan/>`)
	if len(problems) == 0 {
		t.Fatal("DTD was accepted")
	}
	if strings.Contains(out, `"kind":"observation"`) {
		t.Fatalf("records from a DTD input: %s", out)
	}
}

func osReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

func jsonNumber(s string) any {
	var v any
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	_ = dec.Decode(&v)
	return v
}
