package app

import (
	"os"
	"strings"
	"testing"
)

// --plain prints each record's main target and nothing else, while the
// default and --raw forms stay JSON Lines.
func TestPlainResultsAndHosts(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
	}{
		{"results-pro-10", []string{"results", "--plain", "testdata/scans/pro-10.nessus"}},
		{"hosts-pro-10", []string{"hosts", "--plain", "testdata/scans/pro-10.nessus"}},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got := runInvoke(t, nil, c.args...)
			if got.code != 0 {
				t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
			}
			if got.stdout != golden(t, c.name+".plain") {
				t.Errorf("stdout differs\n--- got\n%s\n--- want\n%s", got.stdout, golden(t, c.name+".plain"))
			}
			if strings.Contains(got.stdout, `{"`) {
				t.Errorf("plain output is not records:\n%s", got.stdout)
			}
		})
	}
}

// Raw and shared records name the same target, so --plain gives the same
// lines in either mode.
func TestPlainRawAndSharedAgree(t *testing.T) {
	shared := runInvoke(t, nil, "results", "--plain", "testdata/scans/pro-10.nessus")
	raw := runInvoke(t, nil, "results", "--raw", "--plain", "testdata/scans/pro-10.nessus")
	if shared.code != 0 || raw.code != 0 || shared.stdout != raw.stdout {
		t.Errorf("shared %d %q, raw %d %q", shared.code, shared.stdout, raw.code, raw.stdout)
	}
}

// Problems, including the command's own malformed input, go to stderr only
// under --plain; the good targets still come out and the exit stays 1.
func TestPlainKeepsProblemsOffStdout(t *testing.T) {
	scan := readFile(t, "testdata/scans/pro-10.nessus")
	got := runInvoke(t, scan[:len(scan)-40], "results", "--plain")
	if got.code != 1 {
		t.Fatalf("exit = %d, want 1", got.code)
	}
	if !strings.Contains(got.stderr, "scanparse: -:") && !strings.Contains(got.stderr, "scanparse: testdata") {
		t.Errorf("stderr = %q", got.stderr)
	}
	if got.stdout == "" || strings.Contains(got.stdout, `{"`) || strings.Contains(got.stdout, `"kind"`) {
		t.Errorf("stdout is not plain targets:\n%s", got.stdout)
	}
}

// Plain leaves the record world; --json asks for it, so the two cannot be
// combined.
func TestPlainAndJSONAreExclusive(t *testing.T) {
	got := runInvoke(t, nil, "results", "--plain", "--json", "testdata/scans/pro-10.nessus")
	if got.code != 2 || !strings.Contains(got.stderr, "cannot be combined") {
		t.Errorf("exit %d, stderr %q", got.code, got.stderr)
	}
	got = runInvoke(t, nil, "items", "--plain", "--raw", "testdata/scans/pro-10.nessus")
	if got.code != 2 || !strings.Contains(got.stderr, "many targets") {
		t.Errorf("items raw: exit %d, stderr %q", got.code, got.stderr)
	}
}

// Assets and the stream filters have one target per record; their plain
// output leaves records and keeps upstream problems on stderr.
func TestPlainAssetsMergeAndDiff(t *testing.T) {
	for _, args := range [][]string{
		{"assets", "--plain", "testdata/scans/pro-10.nessus"},
		{"merge", "--plain", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus"},
		{"diff", "--plain", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus"},
		{"items", "--plain", "testdata/scans/pro-10.nessus"},
	} {
		got := runInvoke(t, nil, args...)
		if got.code != 0 {
			t.Errorf("%v exit %d, stderr %q", args, got.code, got.stderr)
			continue
		}
		if got.stdout == "" || strings.Contains(got.stdout, `{"`) {
			t.Errorf("%v output is not plain:\n%s", args, got.stdout)
		}
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
