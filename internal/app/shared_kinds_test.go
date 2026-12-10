package app

import (
	"os"
	"strings"
	"testing"

	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/shared"
)

// TestSharedGoldens checks the default output of the four verbs, which is
// the shared observation kind. --raw remains covered by the Rust goldens.
func TestSharedGoldens(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
	}{
		{"results-edge-identity", []string{"results", "testdata/scans/edge-identity.nessus"}},
		{"items-pro-10", []string{"items", "testdata/scans/pro-10.nessus"}},
		{"merge-retest", []string{"merge", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus"}},
		{"diff-retest", []string{"diff", "testdata/scans/retest-old.nessus", "testdata/scans/retest-new.nessus"}},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got := runInvoke(t, nil, c.args...)
			if got.code != 0 {
				t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
			}
			b, err := os.ReadFile("testdata/golden/" + c.name + ".observation.jsonl")
			if err != nil {
				t.Fatal(err)
			}
			want := string(b)
			if got.stdout != want {
				t.Errorf("stdout differs\n--- got\n%s\n--- want\n%s", tail(got.stdout), tail(want))
			}
			for i, line := range strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n") {
				rec := ckrecord.Rec{Kind: "observation", Raw: []byte(line), Line: i + 1}
				var o ckrecord.Observation
				if err := rec.Decode(&o, 1); err != nil {
					t.Fatalf("line %d: %v", i+1, err)
				}
				if err := shared.Validate(&o); err != nil {
					t.Fatalf("line %d: %v", i+1, err)
				}
			}
		})
	}
}

// TestMixedObservationAndRawStreams feeds lossless and shared records to the
// same commands. The default output must not depend on which shape arrived.
func TestMixedObservationAndRawStreams(t *testing.T) {
	raw := func(path string) string {
		got := runInvoke(t, nil, "results", "--raw", path)
		if got.code != 0 {
			t.Fatalf("results --raw %s: %d %q", path, got.code, got.stderr)
		}
		return got.stdout
	}
	obs := func(path string) string {
		got := runInvoke(t, nil, "results", path)
		if got.code != 0 {
			t.Fatalf("results %s: %d %q", path, got.code, got.stderr)
		}
		return got.stdout
	}
	oldPath := "testdata/scans/retest-old.nessus"
	newPath := "testdata/scans/retest-new.nessus"

	diffBase := runInvoke(t, nil, "diff", oldPath, newPath)
	for _, c := range []struct {
		name  string
		stdin string
		args  []string
	}{
		{"raw old", raw(oldPath), []string{"diff", "-", newPath}},
		{"shared old", obs(oldPath), []string{"diff", "-", newPath}},
		{"raw new", raw(newPath), []string{"diff", oldPath, "-"}},
		{"shared new", obs(newPath), []string{"diff", oldPath, "-"}},
	} {
		got := runInvoke(t, []byte(c.stdin), c.args...)
		if got.code != 0 || got.stdout != diffBase.stdout {
			t.Errorf("%s diff differs: exit %d stderr %q", c.name, got.code, got.stderr)
		}
	}

	mergeBase := runInvoke(t, nil, "merge", oldPath, newPath)
	for _, c := range []struct {
		name  string
		stdin string
		args  []string
	}{
		{"raw old", raw(oldPath), []string{"merge", "-", newPath}},
		{"shared old", obs(oldPath), []string{"merge", "-", newPath}},
		{"raw new", raw(newPath), []string{"merge", oldPath, "-"}},
		{"shared new", obs(newPath), []string{"merge", oldPath, "-"}},
		{"one mixed stream", raw(oldPath) + obs(newPath), []string{"merge"}},
	} {
		got := runInvoke(t, []byte(c.stdin), c.args...)
		if got.code != 0 || got.stdout != mergeBase.stdout {
			t.Errorf("%s merge differs: exit %d stderr %q", c.name, got.code, got.stderr)
		}
	}

	itemsBase := runInvoke(t, nil, "items", oldPath)
	if got := runInvoke(t, []byte(obs(oldPath)), "items"); got.code != 0 || got.stdout != itemsBase.stdout {
		t.Errorf("shared items differ: exit %d stderr %q", got.code, got.stderr)
	}
}

func TestRawModeRefusesObservationsWithoutNumericCheckIDs(t *testing.T) {
	obs := `{"kind":"observation","schema_version":1,"scanner":"nuclei","check_id":"CVE-2021-41773","title":"t","target":{"host":"h"}}`
	for _, args := range [][]string{{"merge", "--raw"}, {"items", "--raw"}} {
		got := runInvoke(t, []byte(obs+"\n"), args...)
		if got.code != 1 {
			t.Errorf("%v exit = %d, want 1; stderr = %q", args, got.code, got.stderr)
		}
		if !strings.Contains(got.stderr, "is not a Nessus plugin ID") {
			t.Errorf("%v stderr = %q", args, got.stderr)
		}
		if !strings.Contains(got.stdout, `"kind":"problem"`) {
			t.Errorf("%v problem record missing: %s", args, got.stdout)
		}
	}
}

func TestInvalidObservationRecordsAreReported(t *testing.T) {
	valid := `{"kind":"observation","schema_version":1,"scanner":"nessus","check_id":"1","title":"t","target":{"host":"h"}}`
	other := `{"kind":"nuclei-result","x":1}`
	version := `{"kind":"observation","schema_version":2,"scanner":"nessus","check_id":"2","title":"t","target":{"host":"h"}}`
	missing := `{"kind":"observation","schema_version":1,"scanner":"nessus","check_id":"3","title":"t"}`
	input := valid + "\n" + other + "\n" + version + "\n" + missing + "\n"
	got := runInvoke(t, []byte(input), "items")
	if got.code != 1 {
		t.Fatalf("exit = %d, want 1; stderr = %q", got.code, got.stderr)
	}
	if !strings.Contains(got.stdout, other) {
		t.Errorf("other kind was not passed through: %s", got.stdout)
	}
	if strings.Count(got.stdout, `"kind":"observation"`) != 1 {
		t.Errorf("good observations = %d, want 1: %s", strings.Count(got.stdout, `"kind":"observation"`), got.stdout)
	}
	if strings.Count(got.stdout, `"kind":"problem"`) != 2 {
		t.Errorf("problems = %d, want 2: %s", strings.Count(got.stdout, `"kind":"problem"`), got.stdout)
	}
	for _, want := range []string{
		"scanparse: -:3: dropping a record: line 3: unsupported \"observation\" schema_version 2",
		"scanparse: -:4: dropping a record: observation has no target.host",
	} {
		if !strings.Contains(got.stderr, want) {
			t.Errorf("stderr %q is missing %q", got.stderr, want)
		}
	}
}
