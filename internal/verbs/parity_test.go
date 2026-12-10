package verbs

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/nessus"
	"github.com/astr4liteEx/scanparse/internal/record"
)

const (
	scans  = "testdata/scans"
	shapes = "pro-10 pro-5 vm-export compliance edge-identity empty-report policy-only"
)

type outcome struct {
	code   int
	stdout string
	stderr string
}

type sourceCase struct {
	name    string
	args    []string
	verb    string
	path    string
	content []byte
	output  bool
	min     *uint8
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

// runInProcess runs one source verb over one input and finishes with the
// problem records and exit code the command line would produce.
func runInProcess(c sourceCase) outcome {
	var stdout, stderr bytes.Buffer
	d := diag.New(&stderr)
	var ok bool
	switch c.verb {
	case "results":
		ok = Results(&stdout, c.path, bytes.NewReader(c.content), nessus.Options{Output: c.output, MinSeverity: c.min}, d, true)
	case "hosts":
		ok = Hosts(&stdout, c.path, bytes.NewReader(c.content), d)
	case "scan":
		ok = Scan(&stdout, c.path, bytes.NewReader(c.content), d)
	}
	for _, p := range d.Problems() {
		stdout.Write(record.AppendProblem(nil, p))
		stdout.WriteByte('\n')
	}
	code := 0
	if !ok || d.Failed() {
		code = 1
	}
	return outcome{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func readScan(t *testing.T, root, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func minSeverity(n uint8) *uint8 { return &n }

// goldenCases are the Rust golden files checked in at testdata/golden.
func goldenCases(t *testing.T, root string) []sourceCase {
	t.Helper()
	var cases []sourceCase
	for _, shape := range splitFields(shapes) {
		path := scans + "/" + shape + ".nessus"
		content := readScan(t, root, path)
		cases = append(cases,
			sourceCase{name: "results-" + shape, verb: "results", path: path, content: content},
			sourceCase{name: "hosts-" + shape, verb: "hosts", path: path, content: content},
			sourceCase{name: "scan-" + shape, verb: "scan", path: path, content: content},
		)
	}
	for _, shape := range []string{"pro-10", "vm-export"} {
		path := scans + "/" + shape + ".nessus"
		cases = append(cases, sourceCase{name: "results-output-" + shape, verb: "results", path: path, content: readScan(t, root, path), output: true})
	}
	path := scans + "/pro-10.nessus"
	cases = append(cases, sourceCase{name: "results-min-severity-pro-10", verb: "results", path: path, content: readScan(t, root, path), min: minSeverity(2)})
	for _, shape := range []string{"doctype", "entity", "v1-root", "broken", "unknown-entity", "control-ref", "surrogate-ref", "invalid-utf8", "cdata"} {
		path := scans + "/hostile/" + shape + ".nessus"
		cases = append(cases, sourceCase{name: "results-hostile-" + shape, verb: "results", path: path, content: readScan(t, root, path), output: true})
	}
	return cases
}

func splitFields(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

func TestRustGoldenFiles(t *testing.T) {
	root := repoRoot(t)
	for _, c := range goldenCases(t, root) {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got := runInProcess(c)
			wantOut, err := os.ReadFile(filepath.Join(root, "testdata", "golden", c.name+".jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			wantErr, err := os.ReadFile(filepath.Join(root, "testdata", "golden", c.name+".err"))
			if err != nil {
				t.Fatal(err)
			}
			if got.stdout != string(wantOut) {
				t.Errorf("stdout differs from %s.jsonl\n--- got\n%s", c.name, diffTail(got.stdout, string(wantOut)))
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

// parseGoldenErr reads the Rust golden .err format: "exit N\n" then stderr.
func parseGoldenErr(t *testing.T, s string) (code int, stderr string) {
	t.Helper()
	nl := bytes.IndexByte([]byte(s), '\n')
	if nl < 0 {
		t.Fatalf("malformed golden .err: %q", s)
	}
	if _, err := fmt.Sscanf(s[:nl], "exit %d", &code); err != nil {
		t.Fatalf("malformed golden .err: %q", s)
	}
	return code, s[nl+1:]
}

// diffTail shows the end of two strings, where a difference is easiest to see.
func diffTail(got, want string) string {
	const n = 600
	if len(got) > n {
		got = "..." + got[len(got)-n:]
	}
	if len(want) > n {
		want = "..." + want[len(want)-n:]
	}
	return "got:  " + got + "\nwant: " + want
}

func TestRustParity(t *testing.T) {
	rust := os.Getenv("SCANPARSE_RUST")
	if rust == "" {
		t.Skip("set SCANPARSE_RUST to the Rust reference binary to compare outputs")
	}
	root := repoRoot(t)

	var cases []sourceCase
	dirs := []string{scans, scans + "/hostile"}
	for _, dir := range dirs {
		entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.IsDir() || filepath.Ext(entry.Name()) != ".nessus" {
				continue
			}
			path := dir + "/" + entry.Name()
			content := readScan(t, root, path)
			shape := entry.Name()[:len(entry.Name())-len(".nessus")]
			for _, verb := range []string{"results", "hosts", "scan"} {
				cases = append(cases, sourceCase{name: verb + "-" + dir + "-" + shape, verb: verb, path: path, content: content})
			}
			cases = append(cases,
				sourceCase{name: "results-output-" + dir + "-" + shape, verb: "results", path: path, content: content, output: true},
				sourceCase{name: "results-min2-" + dir + "-" + shape, verb: "results", path: path, content: content, min: minSeverity(2)},
			)
		}
	}

	// The same synthetic truncation the Rust tests use.
	truncated := readScan(t, root, scans+"/pro-10.nessus")
	truncated = truncated[:len(truncated)-40]
	truncPath := filepath.Join(t.TempDir(), "truncated.nessus")
	if err := os.WriteFile(truncPath, truncated, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"results", "hosts", "scan"} {
		cases = append(cases, sourceCase{name: verb + "-truncated", verb: verb, path: truncPath, content: truncated})
	}

	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			args := append([]string{c.verb}, c.args...)
			if c.output {
				args = append(args, "--output")
			}
			if c.min != nil {
				args = append(args, "--min-severity", "2")
			}
			args = append(args, c.path)
			cmd := exec.Command(rust, args...)
			cmd.Dir = root
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			wantCode := 0
			if err != nil {
				if exit, ok := err.(*exec.ExitError); ok {
					wantCode = exit.ExitCode()
				} else {
					t.Fatal(err)
				}
			}
			want := outcome{code: wantCode, stdout: stdout.String(), stderr: stderr.String()}
			got := runInProcess(c)
			if got != want {
				t.Errorf("differs from Rust\n--- got code=%d stderr=%q\n%s\n--- want code=%d stderr=%q\n%s",
					got.code, got.stderr, diffTail(got.stdout, want.stdout), want.code, want.stderr, diffTail(want.stdout, got.stdout))
			}
		})
	}
}
