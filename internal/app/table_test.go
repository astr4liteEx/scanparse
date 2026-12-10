package app

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/astr4liteEx/chainkit/term"
)

const tableInput = `{"kind":"finding","id":"F-002","severity":"low","title":"Banner"}
{"kind":"note","text":"x"}
{"kind":"finding","id":"F-001","severity":"high","title":"SQLi"}
{"kind":"problem","command":"up","path":"a.md","level":"warning","rule":"r","message":"careful"}
`

const tableTerminalInput = `{"kind":"observation","schema_version":1,"scanner":"nessus","check_id":"57582","title":"SSL Self-Signed Certificate","severity":"medium","target":{"host":"192.0.2.10","ip":"192.0.2.10","port":3389,"protocol":"tcp"}}
{"kind":"host","schema_version":1,"hostname":"192.0.2.10","ips":["192.0.2.10"],"type":"server"}
{"kind":"service","schema_version":1,"hostname":"192.0.2.10","port":3389,"protocol":"tcp","name":"rdp"}
{"kind":"note","text":"x"}
{"kind":"problem","command":"up","path":"a.md","level":"warning","rule":"r","message":"careful"}
`

// The table is drawn from the same record lines: a terminal gets a table and
// upstream problems on stderr only, unknown kinds after it.
func TestTableDrawsOnATerminal(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := runTable(strings.NewReader(tableTerminalInput), &stdout, &stderr,
		term.Style{Mode: term.Plain}, true)
	if err != nil {
		t.Fatalf("runTable: %v", err)
	}
	got, want := stdout.String(), golden(t, "table-terminal.txt")
	if got != want {
		t.Errorf("stdout differs\n--- got\n%s\n--- want\n%s", got, want)
	}
	if strings.Contains(got, "careful") || !strings.Contains(stderr.String(), "careful") {
		t.Errorf("a problem belongs on stderr only: %q %q", got, stderr.String())
	}
}

// table is a filter: off a terminal the records pass through byte for byte.
func TestTablePassesRecordsOffATerminal(t *testing.T) {
	got := runInvoke(t, []byte(tableInput), "table")
	if got.code != 0 || got.stdout != tableInput {
		t.Errorf("exit %d %q", got.code, got.stdout)
	}
	malformed := tableInput + "oops\n"
	got = runInvoke(t, []byte(malformed), "table")
	lines := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
	if got.code != 1 || len(lines) != 5 {
		t.Fatalf("exit %d, %d records: %q", got.code, len(lines), got.stdout)
	}
	for i, line := range lines[:4] {
		if line != strings.Split(tableInput, "\n")[i] {
			t.Errorf("good record %d changed: %q", i, line)
		}
	}
	if !strings.Contains(lines[4], `"rule":"input"`) || !strings.Contains(lines[4], `"line":5`) {
		t.Errorf("problem record = %s", lines[4])
	}
	if !strings.Contains(got.stderr, "scanparse: -:5:") {
		t.Errorf("stderr = %q", got.stderr)
	}
}

// An upstream problem is data: it passes through unchanged and does not
// change the filter's own exit status.
func TestTablePassesUpstreamProblemsOn(t *testing.T) {
	upstream := `{"kind":"problem","command":"up","path":"a.md","level":"error","rule":"r","message":"upstream failed"}` + "\n"
	got := runInvoke(t, []byte(upstream), "table")
	if got.code != 0 || got.stdout != upstream || got.stderr != "" {
		t.Errorf("exit %d %q %q", got.code, got.stdout, got.stderr)
	}
	malformed := upstream + "oops\n"
	got = runInvoke(t, []byte(malformed), "table")
	lines := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
	if got.code != 1 || len(lines) != 2 {
		t.Errorf("exit %d, %d records: %q", got.code, len(lines), got.stdout)
	}
	if lines[0] != strings.TrimSuffix(upstream, "\n") || !strings.Contains(lines[1], `"line":2`) {
		t.Errorf("records = %q", lines)
	}
	if !strings.Contains(got.stderr, "-:2") {
		t.Errorf("stderr = %q", got.stderr)
	}
}

// A malformed line is recovered from: the same good records go out as when
// the bad lines are absent, and the command exits 1 at the end.
func TestTableRecoversGoodRecordsAfterMalformedLines(t *testing.T) {
	good := `{"kind":"finding","id":"F-1","title":"one"}` + "\n" +
		`{"kind":"finding","id":"F-2","title":"two"}` + "\n"
	broken := `{"kind":` + "\n"
	got := runInvoke(t, []byte(good+broken+good+broken), "table")
	want := runInvoke(t, []byte(good+good), "table")
	if got.code != 1 || want.code != 0 {
		t.Fatalf("exit = %d, want exit = %d", got.code, want.code)
	}
	var gotGood, wantGood []string
	for _, line := range strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n") {
		if !strings.Contains(line, `"kind":"problem"`) {
			gotGood = append(gotGood, line)
		}
	}
	for _, line := range strings.Split(strings.TrimSuffix(want.stdout, "\n"), "\n") {
		wantGood = append(wantGood, line)
	}
	if strings.Join(gotGood, "\n") != strings.Join(wantGood, "\n") {
		t.Errorf("good records = %q, want %q", gotGood, wantGood)
	}
}

func TestTableDescribesItselfAsAFilter(t *testing.T) {
	got := runInvoke(t, nil, "table", "--describe")
	if got.code != 0 {
		t.Fatalf("exit %d %q", got.code, got.stderr)
	}
	rec := firstRecord(t, got.stdout)
	roles, _ := rec["roles"].([]any)
	if len(roles) != 1 || roles[0] != "filter" {
		t.Errorf("roles = %v", rec["roles"])
	}
	if input, _ := rec["input"].(string); input != "records" {
		t.Errorf("input = %v", rec["input"])
	}
}

// json is a filter too: --json asks for the records on a terminal.
func TestTableJSONOnATerminalPassesRecords(t *testing.T) {
	old := stdoutIsTerminal
	stdoutIsTerminal = func(any) bool { return true }
	t.Cleanup(func() { stdoutIsTerminal = old })
	got := runInvoke(t, []byte(tableInput), "--json", "table")
	if got.code != 0 || got.stdout != tableInput {
		t.Errorf("exit %d %q", got.code, got.stdout)
	}
}

// firstRecord decodes the one JSON object a --describe answer prints.
func firstRecord(t *testing.T, out string) map[string]any {
	t.Helper()
	var rec map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &rec); err != nil {
		t.Fatalf("describe: %v: %q", err, out)
	}
	return rec
}

// Golden reads a testdata/golden file.
func golden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/golden/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A built-in's records are drawn as tables on a terminal, from the same
// JSON Lines a pipe gets (T1.2, T1.4).
func TestResultsDrawsTableOnATerminal(t *testing.T) {
	old := stdoutIsTerminal
	stdoutIsTerminal = func(any) bool { return true }
	t.Cleanup(func() { stdoutIsTerminal = old })
	got := runInvoke(t, nil, "results", "testdata/scans/pro-10.nessus")
	if got.code != 0 {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}
	want := golden(t, "results-pro-10.table.txt")
	if got.stdout != want {
		t.Errorf("stdout differs\n--- got\n%s\n--- want\n%s", got.stdout, want)
	}
	if strings.Contains(got.stdout, `{"`) {
		t.Errorf("a terminal got records:\n%s", got.stdout)
	}
}

// --json on a terminal gives exactly the pipe's records.
func TestJSONOnATerminalMatchesAPipe(t *testing.T) {
	piped := runInvoke(t, nil, "results", "testdata/scans/pro-10.nessus")
	old := stdoutIsTerminal
	stdoutIsTerminal = func(any) bool { return true }
	t.Cleanup(func() { stdoutIsTerminal = old })
	flagged := runInvoke(t, nil, "results", "--json", "testdata/scans/pro-10.nessus")
	if flagged.code != 0 || flagged.stdout != piped.stdout {
		t.Errorf("--json differs from a pipe")
	}
}
