package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestMain runs the command-line tests from the repository root, so paths in
// the arguments and in the golden files are the same.
func TestMain(m *testing.M) {
	wd, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	// A child helper process may already start at the repository root.
	if _, err := os.Stat(filepath.Join(wd, "testdata", "scans")); err != nil {
		root := filepath.Clean(filepath.Join(wd, "..", ".."))
		if err := os.Chdir(root); err != nil {
			panic(err)
		}
	}
	code := m.Run()
	_ = os.Chdir(wd)
	os.Exit(code)
}

type result struct {
	code           int
	stdout, stderr string
	warning        string // the trusted-extension warning, when one was printed
}

// runInvoke runs the command line in-process with stdin.
func runInvoke(t *testing.T, stdin []byte, args ...string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), args, bytes.NewReader(stdin), &stdout, &stderr)
	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

type commandCase struct {
	name string
	args []string
}

// commandCases are the Rust golden cases run through the command line.
func commandCases() []commandCase {
	shapes := []string{"pro-10", "pro-5", "vm-export", "compliance", "edge-identity", "empty-report", "policy-only"}
	var cases []commandCase
	for _, shape := range shapes {
		path := "testdata/scans/" + shape + ".nessus"
		cases = append(cases,
			commandCase{"results-" + shape, []string{"results", "--raw", path}},
			commandCase{"hosts-" + shape, []string{"hosts", path}},
			commandCase{"scan-" + shape, []string{"scan", path}},
		)
	}
	for _, shape := range []string{"pro-10", "vm-export"} {
		path := "testdata/scans/" + shape + ".nessus"
		cases = append(cases, commandCase{"results-output-" + shape, []string{"results", "--raw", "--output", path}})
	}
	cases = append(cases, commandCase{"results-min-severity-pro-10", []string{"results", "--raw", "--min-severity", "2", "testdata/scans/pro-10.nessus"}})
	for _, shape := range []string{
		"doctype", "entity", "v1-root", "broken", "unknown-entity",
		"control-ref", "surrogate-ref", "invalid-utf8", "cdata",
	} {
		path := "testdata/scans/hostile/" + shape + ".nessus"
		cases = append(cases, commandCase{"results-hostile-" + shape, []string{"results", "--raw", "--output", path}})
	}
	return cases
}

// TestRustGoldenFilesThroughCommands checks the same Rust golden outputs the
// parser tests use, but through chainkit's command line.
func TestRustGoldenFilesThroughCommands(t *testing.T) {
	for _, c := range commandCases() {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got := runInvoke(t, nil, c.args...)
			wantOut, err := os.ReadFile(filepath.Join("testdata", "golden", c.name+".jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			wantErr, err := os.ReadFile(filepath.Join("testdata", "golden", c.name+".err"))
			if err != nil {
				t.Fatal(err)
			}
			if got.stdout != string(wantOut) {
				t.Errorf("stdout differs from %s.jsonl\n--- got\n%s\n--- want\n%s", c.name, tail(got.stdout), tail(string(wantOut)))
			}
			wantCode, wantStderr := parseGoldenErr(t, string(wantErr))
			if got.code != wantCode {
				t.Errorf("exit = %d, want %d", got.code, wantCode)
			}
			if got.stderr != wantStderr {
				t.Errorf("stderr differs\n--- got\n%q\n--- want\n%q", got.stderr, wantStderr)
			}
		})
	}
}

func parseGoldenErr(t *testing.T, s string) (code int, stderr string) {
	t.Helper()
	nl := strings.IndexByte(s, '\n')
	if nl < 0 {
		t.Fatalf("malformed golden .err: %q", s)
	}
	if _, err := fmt.Sscanf(s[:nl], "exit %d", &code); err != nil {
		t.Fatalf("malformed golden .err: %q", s)
	}
	return code, s[nl+1:]
}

func tail(s string) string {
	const n = 600
	if len(s) > n {
		return "..." + s[len(s)-n:]
	}
	return s
}

// TestSeveralInputsQueueTheirProblems checks the Rust order: every good
// record, then the problems, across all inputs.
func TestSeveralInputsQueueTheirProblems(t *testing.T) {
	got := runInvoke(t, nil,
		"results", "--raw",
		"testdata/scans/hostile/doctype.nessus",
		"testdata/scans/compliance.nessus",
		"nope.nessus",
	)
	if got.code != 1 {
		t.Fatalf("exit = %d, want 1; stderr=%q", got.code, got.stderr)
	}
	lines := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("records = %d, want 3: %s", len(lines), got.stdout)
	}
	if !strings.Contains(lines[0], `"kind":"nessus-result"`) || !strings.Contains(lines[0], `"file":"testdata/scans/compliance.nessus"`) {
		t.Errorf("first record = %s", lines[0])
	}
	for _, line := range lines[1:] {
		if !strings.Contains(line, `"kind":"problem"`) || !strings.Contains(line, `"level":"error"`) {
			t.Errorf("problem record = %s", line)
		}
	}
	for _, want := range []string{"refusing a DOCTYPE", "nope.nessus", "No such file or directory (os error 2)"} {
		if !strings.Contains(got.stderr, want) {
			t.Errorf("stderr %q is missing %q", got.stderr, want)
		}
	}
}

// TestStdinAndInputRefusals covers the input layer the commands add.
func TestStdinAndInputRefusals(t *testing.T) {
	scan, err := os.ReadFile("testdata/scans/compliance.nessus")
	if err != nil {
		t.Fatal(err)
	}
	got := runInvoke(t, scan, "results")
	if got.code != 0 {
		t.Fatalf("stdin results = %+v", got)
	}
	if !strings.Contains(got.stdout, `"scan":{"file":"-"`) {
		t.Errorf("stdin scan file:\n%s", got.stdout)
	}

	for _, c := range []struct {
		name   string
		stdin  []byte
		args   []string
		code   int
		stderr string
	}{
		{"stdin twice", nil, []string{"results", "-", "-"}, 2, "stdin can be read once"},
		{"bad severity", nil, []string{"results", "--min-severity", "9", "x"}, 2, "is not 0-4"},
		{"empty input", nil, []string{"scan"}, 1, "the input is empty"},
		{"records stream", []byte(`{"kind":"nessus-result"}`), []string{"hosts"}, 1, "this is a JSON Lines stream"},
		{"compressed", []byte("PK\x03\x04"), []string{"scan"}, 1, "zcat or unzip -p"},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got := runInvoke(t, c.stdin, c.args...)
			if got.code != c.code {
				t.Errorf("exit = %d, want %d; stderr=%q", got.code, c.code, got.stderr)
			}
			if !strings.Contains(got.stderr, c.stderr) {
				t.Errorf("stderr %q is missing %q", got.stderr, c.stderr)
			}
		})
	}
}

// TestTruncatedScanKeepsGoodRecords checks a broken scan reports after the
// partial results and exits 1.
func TestTruncatedScanKeepsGoodRecords(t *testing.T) {
	scan, err := os.ReadFile("testdata/scans/pro-10.nessus")
	if err != nil {
		t.Fatal(err)
	}
	scan = scan[:len(scan)-40]
	got := runInvoke(t, scan, "results")
	if got.code != 1 {
		t.Fatalf("exit = %d, want 1; stderr=%q", got.code, got.stderr)
	}
	lines := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("records = %d, want several", len(lines))
	}
	if !strings.Contains(lines[len(lines)-1], `"kind":"problem"`) {
		t.Errorf("last record = %s", lines[len(lines)-1])
	}
	for _, line := range lines[:len(lines)-1] {
		if strings.Contains(line, `"kind":"problem"`) {
			t.Errorf("problem before good records: %s", line)
		}
	}
}

// TestChainkitEntries checks the command layer chainkit supplies.
func TestChainkitEntries(t *testing.T) {
	if got := runInvoke(t, nil, "version"); got.code != 0 || !strings.Contains(got.stdout, `"kind":"version"`) {
		t.Errorf("version = %+v", got)
	}
	for _, verb := range []string{"results", "hosts", "scan"} {
		got := runInvoke(t, nil, verb, "--describe")
		if got.code != 0 || !strings.Contains(got.stdout, `"name":"`+verb+`"`) || !strings.Contains(got.stdout, `"output":"records"`) {
			t.Errorf("%s --describe = %+v", verb, got)
		}
	}
}

// TestDescribeAdvertisesTheScannerContract checks that every verb's metadata
// comes from the one scanner descriptor: real inputs, lossless kinds and
// shared emits.
func TestDescribeAdvertisesTheScannerContract(t *testing.T) {
	cases := map[string]struct {
		input string
		emits []string
		reads []string
	}{
		"results": {"xml/scan", []string{"observation", "nessus-result"}, nil},
		"assets":  {"xml/scan", []string{"host", "component", "service"}, nil},
		"hosts":   {"xml/nessus", []string{"nessus-host"}, nil},
		"scan":    {"xml/nessus", []string{"nessus-scan"}, nil},
		"items":   {"xml/scan", []string{"observation", "nessus-result"}, []string{"nessus-result", "observation"}},
		"merge":   {"xml/scan", []string{"observation", "nessus-result"}, []string{"nessus-result", "observation"}},
		"diff":    {"xml/scan", []string{"observation", "nessus-result"}, []string{"nessus-result", "observation"}},
	}
	for verb, want := range cases {
		got := runInvoke(t, nil, verb, "--describe")
		if got.code != 0 {
			t.Errorf("%s --describe: exit %d %q", verb, got.code, got.stderr)
			continue
		}
		var d struct {
			Input string   `json:"input"`
			Emits []string `json:"emits"`
			Reads []string `json:"reads"`
		}
		if err := json.Unmarshal([]byte(got.stdout), &d); err != nil {
			t.Errorf("%s --describe: %v: %s", verb, err, got.stdout)
			continue
		}
		if d.Input != want.input {
			t.Errorf("%s input = %q, want %q", verb, d.Input, want.input)
		}
		if !slices.Equal(d.Emits, want.emits) {
			t.Errorf("%s emits = %v, want %v", verb, d.Emits, want.emits)
		}
		if !slices.Equal(d.Reads, want.reads) {
			t.Errorf("%s reads = %v, want %v", verb, d.Reads, want.reads)
		}
	}
}

// TestUnknownXMLRootIsOneClearError checks that an unknown root no longer
// falls through to the Nessus parser.
func TestUnknownXMLRootIsOneClearError(t *testing.T) {
	got := runInvoke(t, []byte(`<report><host/></report>`), "results")
	if got.code != 1 {
		t.Fatalf("exit = %d, want 1; stderr=%q", got.code, got.stderr)
	}
	if !strings.Contains(got.stderr, `unknown XML root "report"`) {
		t.Errorf("stderr = %q", got.stderr)
	}
	if strings.Contains(got.stdout, `"kind":"nessus-result"`) || strings.Contains(got.stdout, `"kind":"observation"`) {
		t.Errorf("unknown root produced records: %s", got.stdout)
	}
}
