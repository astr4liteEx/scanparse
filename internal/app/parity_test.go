package app

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestRustParityCommands compares the whole command line with the Rust
// reference binary, set in SCANPARSE_RUST: every scan fixture through results,
// hosts and scan, the flags, several inputs, stdin and a truncated scan.
// TestRustParityStreams compares items, merge and diff with the Rust
// reference binary, on scans and on the streams the Rust results verb emits.
func TestRustParityStreams(t *testing.T) {
	rust := os.Getenv("SCANPARSE_RUST")
	if rust == "" {
		t.Skip("set SCANPARSE_RUST to the Rust reference binary to compare outputs")
	}
	rust, err := filepath.Abs(rust)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	stream := func(args ...string) []byte {
		t.Helper()
		cmd := exec.Command(rust, args...)
		cmd.Dir = root
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	pro := stream("results", "--output", "testdata/scans/pro-10.nessus")
	old := stream("results", "--output", "testdata/scans/retest-old.nessus")
	newer := stream("results", "--output", "testdata/scans/retest-new.nessus")

	check := func(name string, stdin []byte, args ...string) {
		t.Helper()
		rustArgs := withoutRaw(args)
		cmd := exec.Command(rust, rustArgs...)
		cmd.Dir = root
		cmd.Stdin = bytes.NewReader(stdin)
		var wantOut, wantErr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &wantOut, &wantErr
		err := cmd.Run()
		wantCode := 0
		if exit, ok := err.(*exec.ExitError); ok {
			wantCode = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		got := runInvoke(t, stdin, args...)
		if got.code != wantCode || got.stdout != wantOut.String() || got.stderr != wantErr.String() {
			t.Errorf("%s differs from Rust\n--- got code=%d stderr=%q\n%s\n--- want code=%d stderr=%q\n%s",
				name, got.code, got.stderr, tail(got.stdout), wantCode, wantErr.String(), tail(wantOut.String()))
		}
	}
	check("items-stream", pro, "items", "--raw")
	check("items-stream-output", pro, "items", "--raw", "--output")
	check("merge-stream", pro, "merge", "--raw")
	check("diff-stream-old", old, "diff", "--raw", "-", "testdata/scans/retest-new.nessus")
	check("diff-stream-new", newer, "diff", "--raw", "testdata/scans/retest-old.nessus", "-")
	// Malformed lines are not compared: Go's JSON parser words its errors
	// differently from serde_json (decisions/5.2.md); the ported unit tests
	// check their prefix and line numbers.
	check("items-pro", nil, "items", "--raw", "testdata/scans/pro-10.nessus")
	check("items-output-two", nil, "items", "--raw", "--output", "testdata/scans/pro-10.nessus", "testdata/scans/pro-5.nessus")
	check("items-min-severity", nil, "items", "--raw", "--min-severity", "3", "testdata/scans/pro-10.nessus")
	check("merge-retest", nil, "merge", "--raw", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus")
	check("diff-retest", nil, "diff", "--raw", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus")
	check("diff-output-retest", nil, "diff", "--raw", "--output", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus")
}

// withoutRaw drops --raw, which only the Go command knows.
func withoutRaw(args []string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a != "--raw" {
			out = append(out, a)
		}
	}
	return out
}

func TestRustParityCommands(t *testing.T) {
	rust := os.Getenv("SCANPARSE_RUST")
	if rust == "" {
		t.Skip("set SCANPARSE_RUST to the Rust reference binary to compare outputs")
	}
	rust, err := filepath.Abs(rust)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	var cases []commandCase
	var dirs = []string{"testdata/scans", "testdata/scans/hostile"}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.IsDir() || filepath.Ext(entry.Name()) != ".nessus" {
				continue
			}
			path := dir + "/" + entry.Name()
			for _, verb := range []string{"results", "hosts", "scan"} {
				cases = append(cases, commandCase{verb + "-" + path, []string{verb, path}})
			}
			cases = append(cases,
				commandCase{"results-output-" + path, []string{"results", "--output", path}},
				commandCase{"results-min2-" + path, []string{"results", "--min-severity", "2", path}},
			)
		}
	}
	cases = append(cases,
		commandCase{"several-inputs", []string{
			"results", "testdata/scans/hostile/doctype.nessus",
			"testdata/scans/compliance.nessus", "nope.nessus",
		}},
		commandCase{"stdin-results", []string{"results"}},
		commandCase{"stdin-hosts", []string{"hosts"}},
		commandCase{"stdin-scan", []string{"scan"}},
	)
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			var stdin []byte
			if len(c.args) == 1 {
				stdin, err = os.ReadFile("testdata/scans/compliance.nessus")
				if err != nil {
					t.Fatal(err)
				}
			}
			args := append([]string{c.args[0]}, c.args[1:]...)
			cmd := exec.Command(rust, args...)
			cmd.Dir = root
			cmd.Stdin = bytes.NewReader(stdin)
			var wantOut, wantErr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &wantOut, &wantErr
			err := cmd.Run()
			wantCode := 0
			if exit, ok := err.(*exec.ExitError); ok {
				wantCode = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}

			goArgs := args
			if args[0] == "results" {
				goArgs = append([]string{"results", "--raw"}, args[1:]...)
			}
			got := runInvoke(t, stdin, goArgs...)
			if got.code != wantCode || got.stdout != wantOut.String() || got.stderr != wantErr.String() {
				t.Errorf("differs from Rust\n--- got code=%d stderr=%q\n%s\n--- want code=%d stderr=%q\n%s",
					got.code, got.stderr, tail(got.stdout), wantCode, wantErr.String(), tail(wantOut.String()))
			}
		})
	}
}
