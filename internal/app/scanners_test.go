package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stateDir points XDG_STATE_HOME at a temporary directory for one test.
func stateDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("XDG_STATE_HOME", root)
	return filepath.Join(root, "scanparse", "scanners")
}

func TestScannersListShowsBuiltins(t *testing.T) {
	stateDir(t)
	r := runInvoke(t, nil, "scanners", "list", "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{`"kind":"scanparse-scanner"`, `"id":"nessus"`, `"id":"nmap"`, `"trust":"built-in"`} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("list misses %s:\n%s", want, r.stdout)
		}
	}
}

func TestScannersValidateProofPack(t *testing.T) {
	stateDir(t)
	r := runInvoke(t, nil, "scanners", "validate", "testdata/scanners/acme/pack.yaml")
	if r.code != 0 || r.stdout != "" || r.stderr != "" {
		t.Fatalf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
}

func TestScannersInstallDefaultsUnknownDisabled(t *testing.T) {
	dir := stateDir(t)
	r := runInvoke(t, nil, "scanners", "install", "testdata/scanners/acme/pack.yaml")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, `"trust":"unknown"`) || !strings.Contains(r.stdout, `"enabled":false`) {
		t.Fatalf("install record = %s", r.stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, "acme", "pack.yaml")); err != nil {
		t.Fatal(err)
	}
	r = runInvoke(t, nil, "scanners", "list", "--enabled", "--json")
	if strings.Contains(r.stdout, `"id":"acme"`) {
		t.Fatalf("disabled pack listed by --enabled:\n%s", r.stdout)
	}
	if got := runInvoke(t, nil, "results", "testdata/scanners/acme/fixtures/basic.xml"); got.code != 1 {
		t.Fatalf("disabled pack was detected: exit %d %s", got.code, got.stderr)
	}
}

func TestScannersInstallUsageRules(t *testing.T) {
	stateDir(t)
	for _, args := range [][]string{
		{"scanners", "install", "--trust", "built-in", "testdata/scanners/acme/pack.yaml"},
		{"scanners", "install", "--enable", "testdata/scanners/acme/pack.yaml"},
	} {
		if r := runInvoke(t, nil, args...); r.code != 2 {
			t.Fatalf("%v: exit %d, want 2 (%s)", args, r.code, r.stderr)
		}
	}
	if r := runInvoke(t, nil, "scanners", "remove", "nessus"); r.code != 2 {
		t.Fatalf("remove builtin: exit %d, want 2", r.code)
	}
	if r := runInvoke(t, nil, "scanners", "remove", "nonesuch"); r.code != 1 {
		t.Fatalf("remove unknown: exit %d, want 1", r.code)
	}
}

func TestScannersInstallEnableAndRead(t *testing.T) {
	stateDir(t)
	r := runInvoke(t, nil, "scanners", "install", "--trust", "local", "--enable", "testdata/scanners/acme/pack.yaml")
	if r.code != 0 {
		t.Fatalf("install: exit %d %s", r.code, r.stderr)
	}
	results := runInvoke(t, nil, "results", "testdata/scanners/acme/fixtures/basic.xml")
	if results.code != 0 {
		t.Fatalf("results: exit %d %s", results.code, results.stderr)
	}
	lines := strings.Split(strings.TrimSpace(results.stdout), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"kind":"observation"`) || !strings.Contains(lines[0], `"scanner":"acme"`) {
		t.Fatalf("results = %s", results.stdout)
	}
	assets := runInvoke(t, nil, "assets", "testdata/scanners/acme/fixtures/basic.xml")
	if assets.code != 0 || !strings.Contains(assets.stdout, `"kind":"host"`) {
		t.Fatalf("assets: exit %d out %s err %s", assets.code, assets.stdout, assets.stderr)
	}
	if r := runInvoke(t, nil, "scanners", "remove", "acme"); r.code != 0 {
		t.Fatalf("remove: exit %d %s", r.code, r.stderr)
	}
	if r := runInvoke(t, nil, "results", "testdata/scanners/acme/fixtures/basic.xml"); r.code != 1 {
		t.Fatalf("results after remove: exit %d, want 1", r.code)
	}
}

func TestScannersDescribeFile(t *testing.T) {
	stateDir(t)
	r := runInvoke(t, nil, "scanners", "describe", "testdata/scanners/acme/pack.yaml")
	if r.code != 0 {
		t.Fatalf("exit %d %s", r.code, r.stderr)
	}
	for _, want := range []string{`"origin":"file"`, `"trust":"unknown"`, `"enabled":false`, `"id":"acme"`} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("describe misses %s:\n%s", want, r.stdout)
		}
	}
}

func TestScannersAmbiguityRefused(t *testing.T) {
	stateDir(t)
	for _, id := range []string{"alpha", "beta"} {
		dir := t.TempDir()
		packYAML := `schema_version: 1
id: ` + id + `
version: 1.0.0
name: ` + id + ` export
description: An invented export.
maintainer: Test
license: Apache-2.0
input: xml
detect:
  - xml:
      roots: [AcmeScan]
capabilities:
  stream: true
mapping:
  stream:
    - kind: observation
      foreach: /AcmeScan/finding
      members:
        check_id: {path: "@id"}
        title: {path: title}
        target.host: {path: host}
fixtures:
  - name: basic
    input: fixtures/in.xml
    records: fixtures/out.jsonl
`
		files := map[string]string{
			"in.xml":    `<AcmeScan><finding id="A-1"><title>T</title><host>h.example.test</host></finding></AcmeScan>`,
			"out.jsonl": "",
		}
		mustWrite(t, filepath.Join(dir, "pack.yaml"), packYAML)
		mustWrite(t, filepath.Join(dir, "fixtures", "in.xml"), files["in.xml"])
		mustWrite(t, filepath.Join(dir, "fixtures", "out.jsonl"), files["out.jsonl"])
		if r := runInvoke(t, nil, "scanners", "install", "--trust", "local", "--enable", filepath.Join(dir, "pack.yaml")); r.code != 0 {
			t.Fatalf("install %s: exit %d %s", id, r.code, r.stderr)
		}
	}
	r := runInvoke(t, nil, "results", "testdata/scanners/acme/fixtures/basic.xml")
	if r.code != 1 {
		t.Fatalf("ambiguous input: exit %d, want 1", r.code)
	}
	for _, want := range []string{"ambiguous", "alpha 1.0.0 (local)", "beta 1.0.0 (local)"} {
		if !strings.Contains(r.stderr, want) {
			t.Fatalf("ambiguity misses %q:\n%s", want, r.stderr)
		}
	}
	if strings.Contains(r.stdout, `"kind":"observation"`) {
		t.Fatalf("ambiguous input emitted records:\n%s", r.stdout)
	}
}

func TestScannersValidateFailureIsProblem(t *testing.T) {
	stateDir(t)
	dir := t.TempDir()
	yaml := `schema_version: 1
id: acme
version: 1.0.0
name: Acme
description: bad
maintainer: none
license: Apache-2.0
input: xml
detect:
  - xml:
      roots: [AcmeScan]
capabilities:
  stream: true
mapping:
  stream:
    - kind: observation
      foreach: /AcmeScan/finding
      members:
        check_id: {path: "@id"}
        title: {path: title}
        target.host: {path: host}
fixtures:
  - name: basic
    input: fixtures/in.xml
    records: fixtures/out.jsonl
trust: verified
`
	mustWrite(t, filepath.Join(dir, "pack.yaml"), yaml)
	mustWrite(t, filepath.Join(dir, "fixtures", "in.xml"), "<AcmeScan/>")
	mustWrite(t, filepath.Join(dir, "fixtures", "out.jsonl"), "")
	r := runInvoke(t, nil, "scanners", "validate", filepath.Join(dir, "pack.yaml"))
	if r.code != 1 {
		t.Fatalf("exit %d, want 1", r.code)
	}
	if !strings.Contains(r.stdout, `"rule":"pack.metadata"`) || !strings.Contains(r.stderr, "unknown field") {
		t.Fatalf("stdout %q stderr %q", r.stdout, r.stderr)
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
