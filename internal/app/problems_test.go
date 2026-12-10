package app

import (
	"os"
	"strings"
	"testing"

	"github.com/astr4liteEx/scanparse/internal/jsonobj"
)

// records decodes JSON Lines, failing the test on a malformed line.
func records(t *testing.T, out string) []*jsonobj.Object {
	t.Helper()
	var recs []*jsonobj.Object
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if line == "" {
			continue
		}
		o, err := jsonobj.ParseObject([]byte(line))
		if err != nil {
			t.Fatalf("record %q: %v", line, err)
		}
		recs = append(recs, o)
	}
	return recs
}

func kindOf(o *jsonobj.Object) string {
	s, _ := jsonobj.AsString(mustGetApp(o, "kind"))
	return s
}

func assertProblem(t *testing.T, o *jsonobj.Object, path string, line uint64, wantLine bool) {
	t.Helper()
	if kindOf(o) != "problem" {
		t.Fatalf("kind = %q", kindOf(o))
	}
	if command, _ := jsonobj.AsString(mustGetApp(o, "command")); command != "scanparse" {
		t.Errorf("command = %q", command)
	}
	if got, _ := jsonobj.AsString(mustGetApp(o, "path")); got != path {
		t.Errorf("path = %q, want %q", got, path)
	}
	if level, _ := jsonobj.AsString(mustGetApp(o, "level")); level != "error" {
		t.Errorf("level = %q", level)
	}
	if rule, _ := jsonobj.AsString(mustGetApp(o, "rule")); rule == "" {
		t.Error("rule is empty")
	}
	if message, _ := jsonobj.AsString(mustGetApp(o, "message")); message == "" {
		t.Error("message is empty")
	}
	gotLine, _ := jsonobj.AsUint(mustGetApp(o, "line"))
	if (wantLine && gotLine != line) || (!wantLine && gotLine != 0) {
		t.Errorf("line = %d, want %d (wantLine %v)", gotLine, line, wantLine)
	}
}

func TestTruncatedScanReportsAfterPartialResults(t *testing.T) {
	xml, err := os.ReadFile("testdata/scans/pro-10.nessus")
	if err != nil {
		t.Fatal(err)
	}
	xml = xml[:len(xml)-40]
	for _, verb := range []string{"results", "hosts", "items", "merge"} {
		got := runInvoke(t, xml, verb)
		if got.code != 1 {
			t.Errorf("%s exit = %d, stderr = %q", verb, got.code, got.stderr)
			continue
		}
		recs := records(t, got.stdout)
		if len(recs) < 2 {
			t.Errorf("%s records = %d", verb, len(recs))
			continue
		}
		for _, o := range recs[:len(recs)-1] {
			if kindOf(o) == "problem" {
				t.Errorf("%s problem before the end", verb)
			}
		}
		p := recs[len(recs)-1]
		n, _ := jsonobj.AsUint(mustGetApp(p, "line"))
		assertProblem(t, p, "-", n, true)
		if n == 0 {
			t.Errorf("%s problem has no line", verb)
		}
		message, _ := jsonobj.AsString(mustGetApp(p, "message"))
		if !strings.Contains(got.stderr, message) {
			t.Errorf("%s stderr %q is missing %q", verb, got.stderr, message)
		}
	}
	got := runInvoke(t, xml, "scan")
	if got.code != 1 {
		t.Fatalf("scan exit = %d", got.code)
	}
	recs := records(t, got.stdout)
	if len(recs) != 1 {
		t.Fatalf("scan records = %d", len(recs))
	}
	n, _ := jsonobj.AsUint(mustGetApp(recs[0], "line"))
	assertProblem(t, recs[0], "-", n, true)
}

func TestBadRecordLinesAreReportedAfterGoodGroupedOutput(t *testing.T) {
	result := runInvoke(t, nil, "results", "testdata/scans/compliance.nessus").stdout
	input := []byte(result + "not json\n{\"kind\":\"nessus-result\",\"schema_version\":2}\n" + result)
	for _, verb := range []string{"items", "merge"} {
		got := runInvoke(t, input, verb)
		if got.code != 1 {
			t.Errorf("%s exit = %d, stderr = %q", verb, got.code, got.stderr)
			continue
		}
		recs := records(t, got.stdout)
		if len(recs) < 3 {
			t.Errorf("%s records = %d", verb, len(recs))
			continue
		}
		problems := recs[len(recs)-2:]
		for _, o := range recs[:len(recs)-2] {
			if kindOf(o) == "problem" {
				t.Errorf("%s problem before the end", verb)
			}
		}
		assertProblem(t, problems[0], "-", 2, true)
		assertProblem(t, problems[1], "-", 3, true)
		if !strings.Contains(got.stderr, "scanparse: -:2:") || !strings.Contains(got.stderr, "scanparse: -:3:") {
			t.Errorf("%s stderr = %q", verb, got.stderr)
		}
	}
}

func TestBrokenNewSideOfDiffReportsAfterPartialResults(t *testing.T) {
	xml, err := os.ReadFile("testdata/scans/pro-10.nessus")
	if err != nil {
		t.Fatal(err)
	}
	got := runInvoke(t, xml[:len(xml)-40], "diff", "testdata/scans/retest-old.nessus", "-")
	if got.code != 1 {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	recs := records(t, got.stdout)
	if len(recs) < 2 {
		t.Fatalf("records = %d", len(recs))
	}
	for _, o := range recs[:len(recs)-1] {
		if kindOf(o) != "observation" {
			t.Errorf("trailing record %q inside the results", kindOf(o))
		}
	}
	n, _ := jsonobj.AsUint(mustGetApp(recs[len(recs)-1], "line"))
	assertProblem(t, recs[len(recs)-1], "-", n, true)
}
