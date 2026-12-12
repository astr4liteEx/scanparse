package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEndToEndBuiltinSelection compares detection with an explicit
// --scanner for the two embedded scanners.
func TestEndToEndBuiltinSelection(t *testing.T) {
	stateDir(t)
	for _, c := range []struct {
		id, input string
	}{
		{"nessus", "testdata/scans/pro-10.nessus"},
		{"nmap", "testdata/scans/nmap-basic.xml"},
	} {
		detected := runInvoke(t, nil, "results", c.input)
		explicit := runInvoke(t, nil, "results", "--scanner", c.id, c.input)
		if detected.code != 0 || explicit.code != 0 {
			t.Fatalf("%s: detected %d, explicit %d (%s)", c.id, detected.code, explicit.code, explicit.stderr)
		}
		if detected.stdout != explicit.stdout {
			t.Fatalf("%s explicit output differs:\n%s\n---\n%s", c.id, tail(explicit.stdout), tail(detected.stdout))
		}
		if !strings.Contains(explicit.stdout, `"scanner":"`+c.id+`"`) {
			t.Fatalf("%s output lacks its scanner: %s", c.id, tail(explicit.stdout))
		}
	}
}

// TestEndToEndDeclarativePackSelection installs the proof pack, then reads it
// by detection and by explicit selection, including the stream verbs.
func TestEndToEndDeclarativePackSelection(t *testing.T) {
	stateDir(t)
	if r := runInvoke(t, nil, "scanners", "install", "--trust", "local", "--enable", "testdata/scanners/acme/pack.yaml"); r.code != 0 {
		t.Fatalf("install: exit %d %s", r.code, r.stderr)
	}
	input := "testdata/scanners/acme/fixtures/basic.xml"
	detected := runInvoke(t, nil, "results", input)
	explicit := runInvoke(t, nil, "results", "--scanner", "acme", input)
	if detected.code != 0 || explicit.code != 0 || detected.stdout != explicit.stdout {
		t.Fatalf("detected %d / explicit %d\n%s\n---\n%s", detected.code, explicit.code, explicit.stdout, detected.stderr)
	}
	if !strings.Contains(explicit.stdout, `"scanner":"acme"`) || strings.Contains(explicit.stdout, `"scanner":"nessus"`) {
		t.Fatalf("explicit pack output = %s", explicit.stdout)
	}
	assets := runInvoke(t, nil, "assets", "--scanner", "acme", input)
	if assets.code != 0 || !strings.Contains(assets.stdout, `"kind":"host"`) {
		t.Fatalf("assets explicit: exit %d stdout %s stderr %s", assets.code, assets.stdout, assets.stderr)
	}
	for _, verb := range []string{"items", "merge"} {
		got := runInvoke(t, nil, verb, "--scanner", "acme", input)
		if got.code != 0 || !strings.Contains(got.stdout, `"scanner":"acme"`) {
			t.Fatalf("%s explicit: exit %d stdout %s stderr %s", verb, got.code, got.stdout, got.stderr)
		}
	}
	diff := runInvoke(t, nil, "diff", "--scanner", "acme", input, input)
	if diff.code != 0 || !strings.Contains(diff.stdout, `"state":"present"`) {
		t.Fatalf("diff explicit: exit %d stdout %s stderr %s", diff.code, diff.stdout, diff.stderr)
	}
}

// TestEndToEndAdapterSelection selects an installed executable adapter and
// exercises the shared-record output of both source verbs.
func TestEndToEndAdapterSelection(t *testing.T) {
	stateDir(t)
	f := writeFakeAdapter(t, "acmeadapter", "fake-adapter-acmeadapter", fakeAdapterBody("acmeadapter"))
	if r := runInvoke(t, nil, "scanners", "install", "--trust", "local", "--enable", f.pack); r.code != 0 {
		t.Fatalf("install: exit %d %s", r.code, r.stderr)
	}
	results := runInvoke(t, nil, "results", "--scanner", "acmeadapter", f.input)
	if results.code != 0 || !strings.Contains(results.stdout, `"kind":"observation"`) || !strings.Contains(results.stdout, `"scanner":"acmeadapter"`) {
		t.Fatalf("results: exit %d stdout %s stderr %s", results.code, results.stdout, results.stderr)
	}
	assets := runInvoke(t, nil, "assets", "--scanner", "acmeadapter", f.input)
	if assets.code != 0 || !strings.Contains(assets.stdout, `"kind":"host"`) || !strings.Contains(assets.stdout, `"scanner":"acmeadapter"`) {
		t.Fatalf("assets: exit %d stdout %s stderr %s", assets.code, assets.stdout, assets.stderr)
	}
	if _, err := os.Stat(f.marker); err != nil {
		t.Fatalf("the selected adapter did not run: %v", err)
	}
}

// TestScannerSelectionRefusals covers unknown, disabled and untrusted ids and
// a record stream, all usage errors that emit no records.
func TestScannerSelectionRefusals(t *testing.T) {
	dir := stateDir(t)
	f := writeFakeAdapter(t, "acmeadapter", "fake-adapter-acmeadapter", fakeAdapterBody("acmeadapter"))
	if r := runInvoke(t, nil, "scanners", "install", f.pack); r.code != 0 {
		t.Fatalf("install: exit %d %s", r.code, r.stderr)
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"unknown", []string{"results", "--scanner", "nope", "testdata/scans/pro-10.nessus"}, "unknown scanner"},
		{"disabled", []string{"results", "--scanner", "acmeadapter", f.input}, "installed but disabled"},
	}
	for _, c := range cases {
		got := runInvoke(t, nil, c.args...)
		if got.code != 2 || !strings.Contains(got.stderr, c.want) || got.stdout != "" {
			t.Errorf("%s: exit %d stdout %q stderr %q", c.name, got.code, got.stdout, got.stderr)
		}
	}
	if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
		t.Fatalf("a refused disabled adapter ran: %v", err)
	}
	stream := runInvoke(t, []byte(`{"kind":"nessus-result"}`), "results", "--scanner", "nessus")
	if stream.code != 2 || !strings.Contains(stream.stderr, "record stream") {
		t.Fatalf("record stream: exit %d stderr %q", stream.code, stream.stderr)
	}

	// Make the install enabled but untrusted, the state the registry refuses.
	index := filepath.Join(dir, "index.json")
	data, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	text = strings.ReplaceAll(text, `"enabled": false`, `"enabled": true`)
	text = strings.ReplaceAll(text, `"trust": "unknown"`, `"trust": "local"`)
	text = strings.ReplaceAll(text, `"trust": "local"`, `"trust": "unknown"`)
	if err := os.WriteFile(index, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	untrusted := runInvoke(t, nil, "results", "--scanner", "acmeadapter", f.input)
	if untrusted.code != 2 || !strings.Contains(untrusted.stderr, "untrusted") {
		t.Fatalf("untrusted: exit %d stderr %q", untrusted.code, untrusted.stderr)
	}
}

// TestAmbiguityListsCandidatesAndExplicitSelectionEscapes proves detection
// never silently picks and that --scanner resolves the same input.
func TestAmbiguityListsCandidatesAndExplicitSelectionEscapes(t *testing.T) {
	stateDir(t)
	if r := runInvoke(t, nil, "scanners", "install", "--trust", "local", "--enable", "testdata/scanners/acme/pack.yaml"); r.code != 0 {
		t.Fatalf("install acme: exit %d %s", r.code, r.stderr)
	}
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
		mustWrite(t, filepath.Join(dir, "pack.yaml"), packYAML)
		mustWrite(t, filepath.Join(dir, "fixtures", "in.xml"), `<AcmeScan><finding id="A-1"><title>T</title><host>h.example.test</host></finding></AcmeScan>`)
		mustWrite(t, filepath.Join(dir, "fixtures", "out.jsonl"), "")
		if r := runInvoke(t, nil, "scanners", "install", "--trust", "local", "--enable", filepath.Join(dir, "pack.yaml")); r.code != 0 {
			t.Fatalf("install %s: exit %d %s", id, r.code, r.stderr)
		}
	}
	input := "testdata/scanners/acme/fixtures/basic.xml"
	ambiguous := runInvoke(t, nil, "results", input)
	if ambiguous.code != 1 || !strings.Contains(ambiguous.stderr, "ambiguous") {
		t.Fatalf("ambiguity: exit %d stderr %q", ambiguous.code, ambiguous.stderr)
	}
	for _, want := range []string{"acme 1.0.0 (local)", "alpha 1.0.0 (local)", "beta 1.0.0 (local)", "--scanner"} {
		if !strings.Contains(ambiguous.stderr, want) {
			t.Errorf("ambiguity misses %q: %s", want, ambiguous.stderr)
		}
	}
	if strings.Contains(ambiguous.stdout, `"kind":"observation"`) {
		t.Fatalf("ambiguity emitted records: %s", ambiguous.stdout)
	}
	explicit := runInvoke(t, nil, "results", "--scanner", "acme", input)
	if explicit.code != 0 || !strings.Contains(explicit.stdout, `"scanner":"acme"`) {
		t.Fatalf("explicit escape: exit %d stdout %s stderr %s", explicit.code, explicit.stdout, explicit.stderr)
	}
}

// TestScanReadingCommandsDoNotDescribeAdapterExtensions checks the 08.4
// caveat: a recommended adapter name on PATH must not run for a scan-reading
// command, so it cannot shadow --scanner.
func TestScanReadingCommandsDoNotDescribeAdapterExtensions(t *testing.T) {
	stateDir(t)
	f := writeFakeAdapter(t, "acmeadapter", "scanparse-adapter-acmeadapter", fakeAdapterBody("acmeadapter"))
	if r := runInvoke(t, nil, "results", "--scanner", "nessus", "testdata/scans/pro-10.nessus"); r.code != 0 {
		t.Fatalf("results: exit %d %s", r.code, r.stderr)
	}
	if r := runInvoke(t, nil, "assets", "testdata/scans/nmap-basic.xml"); r.code != 0 {
		t.Fatalf("assets: exit %d %s", r.code, r.stderr)
	}
	if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
		t.Fatalf("a scan-reading command described the adapter extension: %v", err)
	}
}
