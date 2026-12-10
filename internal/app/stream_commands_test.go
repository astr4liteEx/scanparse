package app

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/astr4liteEx/scanparse/internal/jsonobj"
)

// streamCases are the Rust golden cases for items, merge and diff.
func streamCases() []commandCase {
	return []commandCase{
		{"items-pro-10", []string{"items", "--raw", "testdata/scans/pro-10.nessus"}},
		{"items-output-pro-10", []string{"items", "--raw", "--output", "testdata/scans/pro-10.nessus"}},
		{"items-two-scans", []string{"items", "--raw", "testdata/scans/pro-10.nessus", "testdata/scans/pro-5.nessus"}},
		{"items-min-severity-pro-10", []string{"items", "--raw", "--min-severity", "3", "testdata/scans/pro-10.nessus"}},
		{"merge-retest", []string{"merge", "--raw", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus"}},
		{"diff-retest", []string{"diff", "--raw", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus"}},
		{"diff-output-retest", []string{"diff", "--raw", "--output", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus"}},
	}
}

// TestRustGoldenFilesThroughStreamCommands checks the Rust golden outputs for
// items, merge and diff through chainkit's command line.
func TestRustGoldenFilesThroughStreamCommands(t *testing.T) {
	for _, c := range streamCases() {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got := runInvoke(t, nil, c.args...)
			wantOut, err := os.ReadFile("testdata/golden/" + c.name + ".jsonl")
			if err != nil {
				t.Fatal(err)
			}
			wantErr, err := os.ReadFile("testdata/golden/" + c.name + ".err")
			if err != nil {
				t.Fatal(err)
			}
			if got.stdout != string(wantOut) {
				t.Errorf("stdout differs from %s.jsonl\n--- got\n%s\n--- want\n%s", c.name, tail(got.stdout), tail(string(wantOut)))
			}
			wantCode, wantStderr := parseGoldenErr(t, string(wantErr))
			if got.code != wantCode || got.stderr != wantStderr {
				t.Errorf("exit/stderr = %d %q, want %d %q", got.code, got.stderr, wantCode, wantStderr)
			}
		})
	}
}

func TestAStreamAndTheScanGiveTheSameItems(t *testing.T) {
	stream := runInvoke(t, nil, "results", "--output", "testdata/scans/pro-10.nessus")
	fromStream := runInvoke(t, []byte(stream.stdout), "items", "--output")
	fromScan := runInvoke(t, nil, "items", "--output", "testdata/scans/pro-10.nessus")
	fix := func(s string) string {
		return strings.ReplaceAll(s, `"file":"testdata/scans/pro-10.nessus"`, `"file":"-"`)
	}
	if fromStream.code != 0 || fix(fromStream.stdout) != fix(fromScan.stdout) {
		t.Fatalf("stream items differ: code=%d stderr=%q", fromStream.code, fromStream.stderr)
	}
}

func TestOtherKindsPassThroughAndBadLinesAreReported(t *testing.T) {
	results := runInvoke(t, nil, "results", "testdata/scans/compliance.nessus")
	input := "{\"kind\":\"finding\",\"title\":\"caf\\u00e9\",  \"n\":1.0}\n" +
		"not json\n" +
		"{\"kind\":\"nessus-result\",\"schema_version\":2}\n" +
		results.stdout
	got := runInvoke(t, []byte(input), "items")
	if got.code != 1 {
		t.Fatalf("exit = %d, want 1", got.code)
	}
	lines := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
	if lines[0] != "{\"kind\":\"finding\",\"title\":\"caf\\u00e9\",  \"n\":1.0}" {
		t.Errorf("first line = %s", lines[0])
	}
	if !strings.Contains(lines[1], `"kind":"observation"`) {
		t.Errorf("second line = %s", lines[1])
	}
	if !strings.Contains(got.stderr, "scanparse: -:2: invalid JSON") {
		t.Errorf("stderr = %q", got.stderr)
	}
	if !strings.Contains(got.stderr, "scanparse: -:3: dropping a record: nessus-result schema_version 2 is newer") {
		t.Errorf("stderr = %q", got.stderr)
	}
}

func TestItemsDropsOutputFromAStreamWithoutTheFlag(t *testing.T) {
	stream := runInvoke(t, nil, "results", "--output", "testdata/scans/pro-10.nessus")
	got := runInvoke(t, []byte(stream.stdout), "items")
	if strings.Contains(got.stdout, "evidence") {
		t.Fatal("evidence survived without --output")
	}
	raw := runInvoke(t, nil, "results", "--raw", "--output", "testdata/scans/pro-10.nessus")
	got = runInvoke(t, []byte(raw.stdout), "items", "--raw")
	if strings.Contains(got.stdout, "plugin_output") {
		t.Fatal("plugin_output survived without --output")
	}
}

func TestAnItemOver16MiBIsSplitIntoPartsThatMergeBack(t *testing.T) {
	out := strings.Repeat("  ii  synthetic-package  1.0.0-1  amd64  a synthetic package\n", 3300)
	escaped, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var stream strings.Builder
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&stream, `{"kind":"nessus-result","schema_version":1,"scan":{"file":"big"},`+
			`"host":{"name":"10.0.0.%d","ip":"10.0.0.%d"},"port":0,"protocol":"tcp",`+
			`"svc_name":"general","severity":0,"plugin_id":22869,`+
			`"plugin_name":"Software Enumeration (SSH)","plugin_family":"General",`+
			`"elements":{"synopsis":["s"]},"plugin_output":%s}`+"\n", i, i, escaped)
	}
	got := runInvoke(t, []byte(stream.String()), "items", "--raw", "--output")
	if got.code != 0 {
		t.Fatalf("exit = %d, stderr=%q", got.code, got.stderr)
	}
	lines := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("records = %d", len(lines))
	}
	hosts := 0
	for i, line := range lines {
		if len(line) > 16*1024*1024 {
			t.Fatalf("record %d is %d bytes", i, len(line))
		}
		rec, err := jsonobj.ParseObject([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		part, _ := rec.Get("part")
		po, _ := jsonobj.AsObject(part)
		index, _ := jsonobj.AsUint(mustGetApp(po, "index"))
		count, _ := jsonobj.AsUint(mustGetApp(po, "count"))
		if index != uint64(i+1) || count != uint64(len(lines)) {
			t.Fatalf("part %d/%d = %d/%d", i, len(lines), index, count)
		}
		hv, _ := rec.Get("hosts")
		ha, _ := jsonobj.AsArray(hv)
		hosts += len(ha)
	}
	if hosts != 100 {
		t.Fatalf("hosts = %d, want 100", hosts)
	}
}

func TestDiffStatesOnTheRetestPair(t *testing.T) {
	got := runInvoke(t, nil, "diff", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus")
	if got.code != 0 {
		t.Fatalf("exit = %d, stderr=%q", got.code, got.stderr)
	}
	states := map[string]map[string]bool{}
	changed := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n") {
		rec, err := jsonobj.ParseObject([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		id, _ := jsonobj.AsString(mustGetApp(rec, "check_id"))
		v, _ := rec.Get("diff")
		d, _ := jsonobj.AsObject(v)
		state, _ := jsonobj.AsString(mustGetApp(d, "state"))
		if states[state] == nil {
			states[state] = map[string]bool{}
		}
		states[state][id] = true
		if cv, ok := d.Get("changed"); ok {
			a, _ := jsonobj.AsArray(cv)
			for _, c := range a {
				s, _ := jsonobj.AsString(c)
				changed[id] = append(changed[id], s)
			}
		}
	}
	need := map[string]string{"present": "57582", "new": "10107", "fixed": "104743", "host-missing": "156899"}
	for state, id := range need {
		if !states[state][id] {
			t.Errorf("%s is not %s: %v", id, state, states)
		}
	}
	if strings.Join(changed["57582"], ",") != "severity" {
		t.Errorf("57582 changed = %v", changed["57582"])
	}
}

func TestDiffWithOutputNamesAChangedOutput(t *testing.T) {
	got := runInvoke(t, nil, "diff", "--output", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus")
	for _, line := range strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n") {
		rec, err := jsonobj.ParseObject([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		id, _ := jsonobj.AsString(mustGetApp(rec, "check_id"))
		if id != "57582" {
			continue
		}
		v, _ := rec.Get("diff")
		d, _ := jsonobj.AsObject(v)
		cv, _ := d.Get("changed")
		a, _ := jsonobj.AsArray(cv)
		var names []string
		for _, c := range a {
			s, _ := jsonobj.AsString(c)
			names = append(names, s)
		}
		if strings.Join(names, ",") != "severity,evidence" {
			t.Fatalf("changed = %v", names)
		}
		return
	}
	t.Fatal("57582 not in diff output")
}

func TestDiffReadsAStreamOnEitherSide(t *testing.T) {
	old := runInvoke(t, nil, "results", "testdata/scans/retest-old.nessus")
	fromStream := runInvoke(t, []byte(old.stdout), "diff", "-", "testdata/scans/retest-new.nessus")
	fromScan := runInvoke(t, nil, "diff", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus")
	if fromStream.code != 0 || fromStream.stdout != fromScan.stdout {
		t.Fatalf("diff stream differs: code=%d stderr=%q", fromStream.code, fromStream.stderr)
	}
}

func TestDiffAgainstItselfIsAllPresentAndUnchanged(t *testing.T) {
	got := runInvoke(t, nil, "diff", "testdata/scans/retest-new.nessus", "testdata/scans/retest-new.nessus")
	for _, line := range strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n") {
		rec, err := jsonobj.ParseObject([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		v, _ := rec.Get("diff")
		d, _ := jsonobj.AsObject(v)
		state, _ := jsonobj.AsString(mustGetApp(d, "state"))
		cv, _ := d.Get("changed")
		a, _ := jsonobj.AsArray(cv)
		if state != "present" || len(a) != 0 {
			t.Fatalf("diff = %s %v", state, a)
		}
	}
}

func TestDiffUsage(t *testing.T) {
	if got := runInvoke(t, nil, "diff", "testdata/scans/pro-10.nessus"); got.code != 2 {
		t.Errorf("one input exit = %d", got.code)
	}
	if got := runInvoke(t, nil, "diff", "-", "-"); got.code != 2 {
		t.Errorf("two stdins exit = %d", got.code)
	}
}

func TestMergeIsIdempotentAndAStreamMergesLikeScans(t *testing.T) {
	once := runInvoke(t, nil, "merge", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus")
	if again := runInvoke(t, []byte(once.stdout), "merge"); again.stdout != once.stdout {
		t.Fatal("merge is not idempotent")
	}
	both := runInvoke(t, nil, "results", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus")
	if merged := runInvoke(t, []byte(both.stdout), "merge"); merged.stdout != once.stdout {
		t.Fatal("a results stream does not merge like scans")
	}
}

func mustGetApp(o *jsonobj.Object, key string) jsonobj.Value {
	v, _ := o.Get(key)
	return v
}
