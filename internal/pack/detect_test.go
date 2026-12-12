package pack

import (
	"bufio"
	"path/filepath"
	"strings"
	"testing"
)

func loadTestPack(t *testing.T, yaml string) *Pack {
	t.Helper()
	dir := writeBundle(t, map[string]string{
		"pack.yaml":          yaml,
		"fixtures/in.xml":    minimalInput,
		"fixtures/out.jsonl": "",
	})
	p, err := Load(filepath.Join(dir, "pack.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDetectXMLTierAndAmbiguity(t *testing.T) {
	a := loadTestPack(t, minimalYAML(minimalDetect, minimalMapping))
	b := loadTestPack(t, strings.Replace(minimalYAML(minimalDetect, minimalMapping), "id: acme", "id: beta", 1))
	if _, err := Select([]*Pack{a, b}, Sniff{XMLRoot: "AcmeScan"}); err == nil {
		t.Fatal("two XML packs matched without an ambiguity error")
	} else {
		amb, ok := err.(*AmbiguousError)
		if !ok {
			t.Fatalf("err = %T %v", err, err)
		}
		if len(amb.Candidates) != 2 || amb.Candidates[0].ID != "acme" || amb.Candidates[1].ID != "beta" {
			t.Fatalf("candidates = %+v", amb.Candidates)
		}
	}
}

func TestDetectHighestTierWins(t *testing.T) {
	xmlPack := loadTestPack(t, minimalYAML(minimalDetect, minimalMapping))
	magic := strings.Replace(minimalYAML(minimalDetect, minimalMapping), "  - xml:\n      roots: [AcmeScan]", "  - magic:\n      prefix: \"<AcmeScan\"", 1)
	magicPack := loadTestPack(t, strings.Replace(magic, "id: acme", "id: alpha", 1))
	match, err := Select([]*Pack{xmlPack, magicPack}, Sniff{XMLRoot: "AcmeScan", Prefix: []byte("<AcmeScan>")})
	if err != nil {
		t.Fatal(err)
	}
	if match.Pack == nil || match.Pack.ID != "alpha" || match.Tier != TierMagic {
		t.Fatalf("match = %+v", match)
	}
}

func TestDetectJSONKeysPointersAndCSV(t *testing.T) {
	jsonYAML := `schema_version: 1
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
      pointers:
        - {path: /format, equals: orbit/export}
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
fixtures:
  - name: basic
    input: fixtures/in.json
    records: fixtures/out.jsonl
`
	csvYAML := `schema_version: 1
id: grid
version: 1.0.0
name: Grid export
description: An invented CSV export.
maintainer: Grid docs
license: Apache-2.0
input: csv
detect:
  - csv:
      header: [id, title, host]
capabilities:
  stream: true
mapping:
  stream:
    - kind: observation
      foreach: rows
      members:
        check_id: {path: id}
        title: {path: title}
        target.host: {path: host}
fixtures:
  - name: basic
    input: fixtures/in.csv
    records: fixtures/out.jsonl
`
	jsonDir := writeBundle(t, map[string]string{
		"pack.yaml": jsonYAML, "fixtures/in.json": `{"format":"orbit/export","findings":[]}`,
		"fixtures/out.jsonl": "",
	})
	jsonPack, err := Load(filepath.Join(jsonDir, "pack.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	csvDir := writeBundle(t, map[string]string{
		"pack.yaml": csvYAML, "fixtures/in.csv": "id,title,host\n",
		"fixtures/out.jsonl": "",
	})
	csvPack, err := Load(filepath.Join(csvDir, "pack.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	jsonSniff := Sniff{JSONPresent: true, JSONRoot: map[string]any{"format": "orbit/export"}}
	match, err := Select([]*Pack{jsonPack}, jsonSniff)
	if err != nil || match.Pack != jsonPack || match.Tier != TierJSONPtr {
		t.Fatalf("json match = %+v, err %v", match, err)
	}
	keyOnly := Sniff{JSONPresent: true, JSONRoot: map[string]any{"format": "other"}}
	match, err = Select([]*Pack{jsonPack}, keyOnly)
	if err != nil || match.Pack != nil {
		t.Fatalf("json key-only match = %+v, err %v", match, err)
	}
	csvSniff := Sniff{CSVPresent: true, CSVHeader: []string{"id", "title", "host"}}
	match, err = Select([]*Pack{csvPack}, csvSniff)
	if err != nil || match.Pack != csvPack || match.Tier != TierCSVHeader {
		t.Fatalf("csv match = %+v, err %v", match, err)
	}
	if _, err := Select([]*Pack{csvPack}, Sniff{CSVPresent: true, CSVHeader: []string{"id"}}); err != nil {
		t.Fatal(err)
	}
}

func TestObserveTruncatedJSONIsAnIdentificationError(t *testing.T) {
	dir := t.TempDir()
	br := newTestReader(t, `{"format":"orbit/export"`)
	if _, err := Observe(br, ""); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("err = %v, want a truncated identification error (%s)", err, dir)
	}
}

func newTestReader(t *testing.T, s string) *bufio.Reader {
	t.Helper()
	return bufio.NewReaderSize(strings.NewReader(s), 2<<20)
}
