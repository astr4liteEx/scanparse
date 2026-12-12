package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeAdapter struct {
	pack   string
	input  string
	marker string
}

func writeFakeAdapter(t *testing.T, id, command, body string) fakeAdapter {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	marker := filepath.Join(root, "ran")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(bin, command)
	scriptBody := fmt.Sprintf("#!/bin/sh\necho ran >> %q\n", marker) + body
	if err := os.WriteFile(script, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	packDir := filepath.Join(root, "pack")
	packPath := filepath.Join(packDir, "pack.yaml")
	yaml := fmt.Sprintf(`schema_version: 1
id: %s
version: 1.0.0
name: %s adapter
description: Invented executable scanner.
maintainer: Test
license: Apache-2.0
input: xml
detect:
  - xml:
      roots: [AcmeAdapterScan]
capabilities:
  stream: true
  assets: true
adapter:
  command: %s
  protocol: scanparse-adapter/1
  timeout_ms: 5000
fixtures:
  - name: basic
    input: fixtures/in.xml
    records: fixtures/out.jsonl
`, id, id, command)
	mustWrite(t, packPath, yaml)
	mustWrite(t, filepath.Join(packDir, "fixtures", "in.xml"),
		`<AcmeAdapterScan><host name="h.example.test"/></AcmeAdapterScan>`)
	mustWrite(t, filepath.Join(packDir, "fixtures", "out.jsonl"),
		`{"kind":"observation","schema_version":1,"scanner":"`+id+`","check_id":"AD-1","title":"Adapter finding","target":{"host":"h.example.test","port":443,"protocol":"tcp"},"severity":"medium"}`+"\n"+
			`{"kind":"host","schema_version":1,"scanner":"`+id+`","hostname":"h.example.test"}`+"\n")
	return fakeAdapter{pack: packPath, input: filepath.Join(packDir, "fixtures", "in.xml"), marker: marker}
}

func fakeAdapterBody(id string) string {
	return `case "$1" in
--describe)
  printf '%s\n' '{"protocol":"scanparse-adapter/1","scanner":"` + id + `","version":"1.0.0","emits":["observation","host"]}'
  ;;
--parse)
  cat >/dev/null
  printf '%s\n' '{"kind":"observation","schema_version":1,"scanner":"` + id + `","check_id":"AD-1","title":"Adapter finding","target":{"host":"h.example.test","port":443,"protocol":"tcp"},"severity":"medium"}'
  printf '%s\n' '{"kind":"host","schema_version":1,"scanner":"` + id + `","hostname":"h.example.test"}'
  ;;
*)
  exit 2
  ;;
esac
`
}

func TestAdapterInstallDoesNotExecuteAndLifecycle(t *testing.T) {
	dir := stateDir(t)
	f := writeFakeAdapter(t, "acmeadapter", "fake-adapter-acmeadapter", fakeAdapterBody("acmeadapter"))
	if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
		t.Fatalf("adapter ran before install: %v", err)
	}
	r := runInvoke(t, nil, "scanners", "install", f.pack)
	if r.code != 0 {
		t.Fatalf("install: exit %d %s", r.code, r.stderr)
	}
	for _, want := range []string{`"trust":"unknown"`, `"enabled":false`, `"status":"not-run"`, `"protocol":"scanparse-adapter/1"`} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("install record misses %s:\n%s", want, r.stdout)
		}
	}
	if data, err := os.ReadFile(f.marker); err == nil {
		t.Fatalf("install executed the adapter: %q", data)
	}
	if r := runInvoke(t, nil, "scanners", "list", "--json"); r.code != 0 || !strings.Contains(r.stdout, `"id":"acmeadapter"`) || !strings.Contains(r.stdout, `"status":"not-run"`) {
		t.Fatalf("list: exit %d\n%s", r.code, r.stdout)
	}
	if r := runInvoke(t, nil, "scanners", "describe", "acmeadapter"); r.code != 0 || !strings.Contains(r.stdout, `"status":"not-run"`) {
		t.Fatalf("describe: exit %d %s", r.code, r.stdout)
	}
	if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
		t.Fatalf("list or plain describe executed the adapter: %v", err)
	}
	if r := runInvoke(t, nil, "scanners", "validate", f.pack); r.code != 0 {
		t.Fatalf("validate: exit %d %s", r.code, r.stderr)
	}
	if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
		t.Fatalf("validate without --run executed the adapter: %v", err)
	}
	r = runInvoke(t, nil, "scanners", "describe", "acmeadapter", "--run")
	if r.code != 0 || !strings.Contains(r.stdout, `"status":"ok"`) {
		t.Fatalf("describe --run: exit %d stdout %s stderr %s", r.code, r.stdout, r.stderr)
	}
	if !strings.Contains(r.stderr, "trusted code") {
		t.Fatalf("describe --run did not warn: %s", r.stderr)
	}
	if _, err := os.Stat(f.marker); err != nil {
		t.Fatalf("describe --run did not execute: %v", err)
	}
	_ = os.Remove(f.marker)
	r = runInvoke(t, nil, "results", f.input)
	if r.code != 1 || !strings.Contains(r.stderr, "installed but disabled") || strings.Contains(r.stdout, `"kind":"observation"`) {
		t.Fatalf("disabled adapter: exit %d stdout %s stderr %s", r.code, r.stdout, r.stderr)
	}
	if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
		t.Fatalf("disabled adapter ran: %v", err)
	}
	if r := runInvoke(t, nil, "scanners", "enable", "acmeadapter"); r.code != 2 {
		t.Fatalf("enable without trust: exit %d, want 2 (%s)", r.code, r.stderr)
	}
	r = runInvoke(t, nil, "scanners", "enable", "acmeadapter", "--trust", "local")
	if r.code != 0 || !strings.Contains(r.stdout, `"trust":"local"`) || !strings.Contains(r.stdout, `"enabled":true`) {
		t.Fatalf("enable: exit %d stdout %s stderr %s", r.code, r.stdout, r.stderr)
	}
	r = runInvoke(t, nil, "results", f.input)
	if r.code != 0 || !strings.Contains(r.stdout, `"kind":"observation"`) || strings.Contains(r.stdout, `"kind":"host"`) {
		t.Fatalf("results through adapter: exit %d stdout %s stderr %s", r.code, r.stdout, r.stderr)
	}
	if _, err := os.Stat(f.marker); err != nil {
		t.Fatalf("enabled adapter did not run: %v", err)
	}
	_ = os.Remove(f.marker)
	r = runInvoke(t, nil, "assets", f.input)
	if r.code != 0 || !strings.Contains(r.stdout, `"kind":"host"`) || strings.Contains(r.stdout, `"kind":"observation"`) {
		t.Fatalf("assets through adapter: exit %d stdout %s stderr %s", r.code, r.stdout, r.stderr)
	}
	if _, err := os.Stat(f.marker); err != nil {
		t.Fatalf("assets did not run the adapter: %v", err)
	}
	if r := runInvoke(t, nil, "scanners", "remove", "acmeadapter"); r.code != 0 {
		t.Fatalf("remove: exit %d %s", r.code, r.stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "acmeadapter")); !os.IsNotExist(err) {
		t.Fatalf("remove left files: %v", err)
	}
	if r := runInvoke(t, nil, "results", f.input); r.code != 1 || strings.Contains(r.stdout, `"kind":"observation"`) {
		t.Fatalf("after remove: exit %d stdout %s", r.code, r.stdout)
	}
}

func TestScannersCommandsDoNotDescribeAdapterExtensions(t *testing.T) {
	stateDir(t)
	f := writeFakeAdapter(t, "acmeadapter", "scanparse-adapter-acmeadapter", fakeAdapterBody("acmeadapter"))
	if r := runInvoke(t, nil, "scanners", "list", "--json"); r.code != 0 {
		t.Fatalf("list: exit %d %s", r.code, r.stderr)
	}
	if r := runInvoke(t, nil, "scanners", "install", f.pack); r.code != 0 {
		t.Fatalf("install: exit %d %s", r.code, r.stderr)
	}
	if r := runInvoke(t, nil, "scanners", "validate", f.pack); r.code != 0 {
		t.Fatalf("validate: exit %d %s", r.code, r.stderr)
	}
	if r := runInvoke(t, nil, "scanners", "describe", "acmeadapter"); r.code != 0 {
		t.Fatalf("describe: exit %d %s", r.code, r.stderr)
	}
	if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
		t.Fatalf("administrative command executed the adapter: %v", err)
	}
	if r := runInvoke(t, nil, "scanners", "describe", "acmeadapter", "--run"); r.code != 0 {
		t.Fatalf("describe --run: exit %d %s", r.code, r.stderr)
	}
	if _, err := os.Stat(f.marker); err != nil {
		t.Fatalf("describe --run did not execute: %v", err)
	}
}

func TestAdapterDescribeRefusesBadHandshakeAndMissingCommand(t *testing.T) {
	stateDir(t)
	f := writeFakeAdapter(t, "badproto", "fake-adapter-badproto", `case "$1" in
--describe)
  printf '%s\n' '{"protocol":"scanparse-adapter/2","scanner":"badproto","version":"1.0.0","emits":["observation"]}'
  ;;
*)
  exit 2
  ;;
esac
`)
	r := runInvoke(t, nil, "scanners", "describe", f.pack, "--run")
	if r.code != 3 || !strings.Contains(r.stdout, `"rule":"adapter.describe"`) || !strings.Contains(r.stdout, `"status":"adapter protocol`) {
		t.Fatalf("bad handshake: exit %d stdout %s stderr %s", r.code, r.stdout, r.stderr)
	}
	missing := writeFakeAdapter(t, "missing", "fake-adapter-missing", fakeAdapterBody("missing"))
	_ = os.Remove(filepath.Join(filepath.Dir(filepath.Dir(missing.pack)), "bin", "fake-adapter-missing"))
	r = runInvoke(t, nil, "scanners", "describe", missing.pack, "--run")
	if r.code != 3 || !strings.Contains(r.stderr, "not on PATH") {
		t.Fatalf("missing command: exit %d stdout %s stderr %s", r.code, r.stdout, r.stderr)
	}
}

func TestAdapterValidateRunChecksFixtures(t *testing.T) {
	stateDir(t)
	f := writeFakeAdapter(t, "acmeadapter", "fake-adapter-acmeadapter", fakeAdapterBody("acmeadapter"))
	if r := runInvoke(t, nil, "scanners", "validate", f.pack, "--run"); r.code != 0 {
		t.Fatalf("validate --run: exit %d stdout %s stderr %s", r.code, r.stdout, r.stderr)
	}
	if _, err := os.Stat(f.marker); err != nil {
		t.Fatalf("validate --run did not execute: %v", err)
	}
	bad := writeFakeAdapter(t, "badrecord", "fake-adapter-badrecord", `case "$1" in
--describe)
  printf '%s\n' '{"protocol":"scanparse-adapter/1","scanner":"badrecord","version":"1.0.0","emits":["observation"]}'
  ;;
--parse)
  cat >/dev/null
  printf '%s\n' '{"kind":"observation","scanner":"badrecord","check_id":"AD-1","target":{"host":"h"}}'
  ;;
*)
  exit 2
  ;;
esac
`)
	r := runInvoke(t, nil, "scanners", "validate", bad.pack, "--run")
	if r.code != 1 || !strings.Contains(r.stdout, `"rule":"pack.fixture"`) {
		t.Fatalf("bad fixture: exit %d stdout %s stderr %s", r.code, r.stdout, r.stderr)
	}
}

func TestAdapterTrustRefusals(t *testing.T) {
	stateDir(t)
	f := writeFakeAdapter(t, "acmeadapter", "fake-adapter-acmeadapter", fakeAdapterBody("acmeadapter"))
	if r := runInvoke(t, nil, "scanners", "install", "--trust", "community", f.pack); r.code != 0 {
		t.Fatalf("install: exit %d %s", r.code, r.stderr)
	}
	if r := runInvoke(t, nil, "scanners", "enable", "acmeadapter", "--trust", "built-in"); r.code != 2 {
		t.Fatalf("enable built-in: exit %d, want 2", r.code)
	}
	if r := runInvoke(t, nil, "scanners", "enable", "acmeadapter", "--trust", "unknown"); r.code != 2 {
		t.Fatalf("enable unknown: exit %d, want 2", r.code)
	}
	if r := runInvoke(t, nil, "scanners", "enable", "nonesuch", "--trust", "local"); r.code != 1 {
		t.Fatalf("enable missing: exit %d, want 1", r.code)
	}
	if r := runInvoke(t, nil, "scanners", "enable", "nessus"); r.code != 2 {
		t.Fatalf("enable builtin: exit %d, want 2", r.code)
	}
}
