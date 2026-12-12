package pack

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeBundle writes a pack and its fixture files into a temporary bundle.
func writeBundle(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func minimalYAML(detect, mapping string) string {
	return `schema_version: 1
id: acme
version: 1.0.0
name: Acme export
description: An invented export.
maintainer: Acme docs
license: Apache-2.0
input: xml
detect:
` + detect + `
capabilities:
  stream: true
mapping:
  stream:
` + mapping + `
fixtures:
  - name: basic
    input: fixtures/in.xml
    records: fixtures/out.jsonl
`
}

const minimalDetect = `  - xml:
      roots: [AcmeScan]`
const minimalMapping = `    - kind: observation
      foreach: /AcmeScan/finding
      members:
        check_id: {path: "@id"}
        title: {path: title}
        target.host: {path: host}
`
const minimalInput = `<AcmeScan><finding id="A-1"><title>T</title><host>h.example.test</host></finding></AcmeScan>`

func TestLoadProofPack(t *testing.T) {
	p, err := Load("../../testdata/scanners/acme/pack.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "acme" || p.Input != "xml" {
		t.Fatalf("pack = %+v", p)
	}
	if !strings.HasPrefix(p.ContentHash, "sha256:") {
		t.Fatalf("hash = %q", p.ContentHash)
	}
	if got := strings.Join(p.SharedKinds(), ","); got != "observation,host" {
		t.Fatalf("shared kinds = %q", got)
	}
}

func TestLoadCanonicalHashIgnoresFormatting(t *testing.T) {
	yaml := minimalYAML(minimalDetect, minimalMapping)
	one := writeBundle(t, map[string]string{
		"pack.yaml": yaml, "fixtures/in.xml": minimalInput, "fixtures/out.jsonl": "",
	})
	two := writeBundle(t, map[string]string{
		"pack.yaml":       strings.Replace(yaml, "id: acme", "# a comment\nid: acme", 1),
		"fixtures/in.xml": minimalInput, "fixtures/out.jsonl": "",
	})
	a, err := Load(filepath.Join(one, "pack.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Load(filepath.Join(two, "pack.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if a.ContentHash != b.ContentHash {
		t.Fatalf("comment changed the hash: %s != %s", a.ContentHash, b.ContentHash)
	}
}

func TestValidateRejectsHostilePacks(t *testing.T) {
	yaml := minimalYAML(minimalDetect, minimalMapping)
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"unknown member", map[string]string{"pack.yaml": strings.Replace(yaml, "license: Apache-2.0", "license: Apache-2.0\nrequest: https://example.test", 1)}, "unknown field"},
		{"trust self promotion", map[string]string{"pack.yaml": strings.Replace(yaml, "license: Apache-2.0", "license: Apache-2.0\ntrust: verified", 1)}, "unknown field"},
		{"reserved id", map[string]string{"pack.yaml": strings.Replace(yaml, "id: acme", "id: nessus", 1)}, "reserved"},
		{"reserved root", map[string]string{"pack.yaml": strings.Replace(yaml, "roots: [AcmeScan]", "roots: [nmaprun]", 1)}, "built-in root"},
		{"lossless", map[string]string{"pack.yaml": strings.Replace(yaml, "input: xml", "input: xml\nlossless: [nessus-result]", 1)}, "lossless"},
		{"duplicate key", map[string]string{"pack.yaml": strings.Replace(yaml, "id: acme", "id: acme\nid: acme2", 1)}, "duplicate key"},
		{"anchor", map[string]string{"pack.yaml": strings.Replace(yaml, "id: acme", "id: &x acme", 1)}, "anchors"},
		{"alias", map[string]string{"pack.yaml": strings.Replace(yaml, "id: acme", "id: &x acme\nother: *x", 1)}, "anchors"},
		{"merge key", map[string]string{"pack.yaml": strings.Replace(yaml, "id: acme", "id: acme\n<<: {a: b}", 1)}, "merge keys"},
		{"multiple documents", map[string]string{"pack.yaml": yaml + "---\nid: two\n"}, "one YAML document"},
		{"unsafe fixture", map[string]string{"pack.yaml": strings.Replace(yaml, "input: fixtures/in.xml", "input: ../in.xml", 1)}, "leaves the bundle"},
		{"missing member", map[string]string{"pack.yaml": strings.Replace(yaml, "        target.host: {path: host}\n", "", 1)}, "required member"},
		{"unknown mapping member", map[string]string{"pack.yaml": strings.Replace(yaml, "target.host: {path: host}", "target.nope: {path: host}", 1)}, "not a observation member"},
		{"unsafe url", map[string]string{"pack.yaml": strings.Replace(yaml, "license: Apache-2.0", "license: Apache-2.0\nhomepage: http://user:pass@example.test", 1)}, "https URL"},
		{"expression path", map[string]string{"pack.yaml": strings.Replace(yaml, "foreach: /AcmeScan/finding", "foreach: //finding", 1)}, "XPath"},
		{"oversized", map[string]string{"pack.yaml": yaml + strings.Repeat("#", MaxPackBytes)}, "larger than"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			dir := writeBundle(t, map[string]string{"fixtures/in.xml": minimalInput, "fixtures/out.jsonl": ""})
			for name, content := range c.files {
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			_, err := Load(filepath.Join(dir, "pack.yaml"))
			if err == nil {
				t.Fatal("Load succeeded, want an error")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %q, want %q", err, c.want)
			}
		})
	}
}

func TestValidateRejectsDuplicateJSONKeys(t *testing.T) {
	files := map[string]string{
		"pack.yaml":          `{"schema_version":1,"id":"acme","id":"other"}`,
		"fixtures/in.xml":    minimalInput,
		"fixtures/out.jsonl": "",
	}
	dir := writeBundle(t, files)
	if _, err := Load(filepath.Join(dir, "pack.yaml")); err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("err = %v, want a duplicate key", err)
	}
}
