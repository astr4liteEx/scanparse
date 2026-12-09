package app

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestRustParityCommands compares the whole command line with the Rust
// reference binary, set in NESSIE_RUST: every scan fixture through results,
// hosts and scan, the flags, several inputs, stdin and a truncated scan.
func TestRustParityCommands(t *testing.T) {
	rust := os.Getenv("NESSIE_RUST")
	if rust == "" {
		t.Skip("set NESSIE_RUST to the Rust reference binary to compare outputs")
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

			got := runInvoke(t, stdin, args...)
			if got.code != wantCode || got.stdout != wantOut.String() || got.stderr != wantErr.String() {
				t.Errorf("differs from Rust\n--- got code=%d stderr=%q\n%s\n--- want code=%d stderr=%q\n%s",
					got.code, got.stderr, tail(got.stdout), wantCode, wantErr.String(), tail(wantOut.String()))
			}
		})
	}
}
