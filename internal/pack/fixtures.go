package pack

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/astr4liteEx/scanparse/internal/diag"
)

// Replay validates every fixture in a data pack. Adapter fixtures are checked
// structurally only in 08.3 because executing an adapter lands in 08.4.
func Replay(p *Pack) Problems {
	var ps Problems
	if p.Adapter != nil {
		return nil
	}
	for _, f := range p.Fixtures {
		if problems := replayFixture(p, f); len(problems) > 0 {
			ps = append(ps, problems...)
		}
	}
	return ps
}

// ReplayAdapter runs an adapter pack's fixtures when run is true. Without
// --run, Load has already checked the fixture files structurally and no
// executable is started.
func ReplayAdapter(p *Pack, run bool) Problems {
	if p.Adapter == nil || !run {
		return nil
	}
	if _, err := p.DescribeAdapter(); err != nil {
		return Problems{{Rule: "adapter.describe", Path: p.Source, Message: err.Error()}}
	}
	var ps Problems
	for _, f := range p.Fixtures {
		if problems := replayAdapterFixture(p, f); len(problems) > 0 {
			ps = append(ps, problems...)
		}
	}
	return ps
}

func replayAdapterFixture(p *Pack, f Fixture) Problems {
	inputPath := filepath.Join(p.Dir, filepath.FromSlash(f.Input))
	input, err := os.ReadFile(inputPath)
	if err != nil {
		return Problems{{Rule: "pack.fixture", Path: inputPath, Message: err.Error()}}
	}
	if len(input) > 16<<20 {
		return Problems{{Rule: "pack.fixture", Path: inputPath, Message: "fixture input is larger than 16 MiB"}}
	}
	wantExit := 0
	if f.Exit != nil {
		wantExit = *f.Exit
	}
	var out bytes.Buffer
	d := diag.New(&bytes.Buffer{})
	run := p.RunAdapter(&out, inputPath, bytes.NewReader(input), nil, d, io.Discard)
	if run.Exit != wantExit {
		return Problems{{Rule: "pack.fixture", Path: inputPath, Message: fmt.Sprintf("fixture %q adapter exit = %d, want %d", f.Name, run.Exit, wantExit)}}
	}
	if run.Err != nil && wantExit != 2 && wantExit != 3 {
		return Problems{{Rule: "pack.fixture", Path: inputPath, Message: fmt.Sprintf("fixture %q adapter failed: %v", f.Name, run.Err)}}
	}
	got, problems := parseJSONLines(out.Bytes())
	if len(d.Problems()) > 0 {
		gotProblems := make([]any, 0, len(d.Problems()))
		for _, problem := range d.Problems() {
			if (wantExit == 2 || wantExit == 3) && (problem.Rule == "adapter.exit" || problem.Rule == "adapter.timeout") {
				continue
			}
			rec := map[string]any{
				"kind":    "problem",
				"path":    problem.Path,
				"rule":    problem.Rule,
				"level":   "error",
				"message": problem.Message,
				"command": "scanparse",
			}
			if problem.Level != "" {
				rec["level"] = problem.Level
			}
			if problem.Line != nil {
				rec["line"] = json.Number(fmt.Sprintf("%d", *problem.Line))
			}
			gotProblems = append(gotProblems, rec)
		}
		problems = append(problems, gotProblems...)
	}
	wantPath := filepath.Join(p.Dir, filepath.FromSlash(f.Records))
	want, err := readJSONLines(wantPath)
	if err != nil {
		return Problems{{Rule: "pack.fixture", Path: wantPath, Message: err.Error()}}
	}
	if !sameSequence(got, want) {
		return Problems{{Rule: "pack.fixture", Path: wantPath, Message: fmt.Sprintf("fixture %q records differ: got %d, want %d", f.Name, len(got), len(want))}}
	}
	if f.Problems != "" {
		problemsPath := filepath.Join(p.Dir, filepath.FromSlash(f.Problems))
		wantProblems, err := readJSONLines(problemsPath)
		if err != nil {
			return Problems{{Rule: "pack.fixture", Path: problemsPath, Message: err.Error()}}
		}
		if !sameSequence(problems, wantProblems) {
			return Problems{{Rule: "pack.fixture", Path: problemsPath, Message: fmt.Sprintf("fixture %q problems differ: got %d, want %d", f.Name, len(problems), len(wantProblems))}}
		}
	}
	return nil
}

func replayFixture(p *Pack, f Fixture) Problems {
	inputPath := filepath.Join(p.Dir, filepath.FromSlash(f.Input))
	input, err := os.ReadFile(inputPath)
	if err != nil {
		return Problems{{Rule: "pack.fixture", Path: inputPath, Message: err.Error()}}
	}
	if len(input) > 16<<20 {
		return Problems{{Rule: "pack.fixture", Path: inputPath, Message: "fixture input is larger than 16 MiB"}}
	}
	var out bytes.Buffer
	d := diag.New(&bytes.Buffer{})
	if p.Capabilities.Stream {
		p.EmitStream(&out, inputPath, bytes.NewReader(input), d)
	} else {
		p.EmitAssets(&out, inputPath, bytes.NewReader(input), false, d)
	}
	got, problems := parseJSONLines(out.Bytes())
	if len(d.Problems()) > 0 {
		gotProblems := make([]any, 0, len(d.Problems()))
		for _, problem := range d.Problems() {
			rec := map[string]any{
				"kind":    "problem",
				"path":    problem.Path,
				"rule":    problem.Rule,
				"level":   "error",
				"message": problem.Message,
				"command": "scanparse",
			}
			if problem.Line != nil {
				rec["line"] = json.Number(fmt.Sprintf("%d", *problem.Line))
			}
			gotProblems = append(gotProblems, rec)
		}
		problems = append(problems, gotProblems...)
	}
	wantPath := filepath.Join(p.Dir, filepath.FromSlash(f.Records))
	want, err := readJSONLines(wantPath)
	if err != nil {
		return Problems{{Rule: "pack.fixture", Path: wantPath, Message: err.Error()}}
	}
	if !sameSequence(got, want) {
		return Problems{{Rule: "pack.fixture", Path: wantPath, Message: fmt.Sprintf("fixture %q records differ: got %d, want %d", f.Name, len(got), len(want))}}
	}
	if f.Problems != "" {
		problemsPath := filepath.Join(p.Dir, filepath.FromSlash(f.Problems))
		wantProblems, err := readJSONLines(problemsPath)
		if err != nil {
			return Problems{{Rule: "pack.fixture", Path: problemsPath, Message: err.Error()}}
		}
		if !sameSequence(problems, wantProblems) {
			return Problems{{Rule: "pack.fixture", Path: problemsPath, Message: fmt.Sprintf("fixture %q problems differ: got %d, want %d", f.Name, len(problems), len(wantProblems))}}
		}
	}
	return nil
}

func readJSONLines(path string) ([]any, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []any
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), MaxLine)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, v)
	}
	return out, scanner.Err()
}

func parseJSONLines(data []byte) ([]any, []any) {
	var records, problems []any
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64<<10), MaxLine)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			continue
		}
		if object, ok := v.(map[string]any); ok && object["kind"] == "problem" {
			problems = append(problems, v)
			continue
		}
		records = append(records, v)
	}
	return records, problems
}

func sameSequence(got, want []any) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if !jsonEqual(got[i], want[i]) {
			return false
		}
	}
	return true
}
