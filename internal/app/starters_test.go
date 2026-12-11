package app

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/astr4liteEx/scanparse/internal/jsonobj"
)

const pro10 = "testdata/scans/pro-10.nessus"

var (
	builtOnce sync.Once
	builtPath string
	builtErr  error
)

// builtNessie builds the command once, for the tests that run starter
// extensions, which call back into SCANPARSE_BIN.
func builtNessie(t *testing.T) string {
	t.Helper()
	builtOnce.Do(func() {
		dir, err := os.MkdirTemp("", "scanparse-starters-")
		if err != nil {
			builtErr = err
			return
		}
		builtPath = filepath.Join(dir, "scanparse")
		cmd := exec.Command("go", "build", "-o", builtPath, "./cmd/scanparse")
		cmd.Env = append(os.Environ(), "GOMAXPROCS=1", "GOFLAGS=-p=1")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			builtErr = err
			t.Logf("go build: %s", stderr.String())
		}
	})
	if builtErr != nil {
		t.Fatal(builtErr)
	}
	return builtPath
}

func haveJQ() bool {
	out, err := exec.Command("jq", "--version").Output()
	if err != nil {
		return false
	}
	v := strings.TrimSpace(string(out))
	return strings.HasPrefix(v, "jq-1.") && func() bool {
		rest := strings.TrimPrefix(v, "jq-1.")
		n := 0
		for i := 0; i < len(rest) && rest[i] >= '0' && rest[i] <= '9'; i++ {
			n = n*10 + int(rest[i]-'0')
		}
		return n >= 7
	}()
}

// runStarter runs the built scanparse with extensions/ first on PATH, as a user
// would after installing the tarball.
func runStarter(t *testing.T, stdin []byte, args ...string) result {
	t.Helper()
	bin := builtNessie(t)
	dir, err := filepath.Abs("extensions")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "NO_COLOR=1")
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	code := 0
	if err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = exit.ExitCode()
	}
	warning, rest := splitTrustWarning(stderr.String())
	return result{code: code, stdout: stdout.String(), stderr: rest, warning: warning}
}

// splitTrustWarning removes the one trusted-extension warning chainkit prints
// before an extension runs, so goldens keep testing the extension's own stderr.
func splitTrustWarning(stderr string) (warning, rest string) {
	const marker = "No sandbox is claimed"
	i := strings.Index(stderr, marker)
	if i < 0 {
		return "", stderr
	}
	start := strings.LastIndex(stderr[:i], "\n") + 1
	end := strings.Index(stderr[i:], "\n")
	if end < 0 {
		end = len(stderr)
	} else {
		end += i + 1
	}
	return stderr[start:end], stderr[:start] + stderr[end:]
}

func TestStarterExtensionGoldens(t *testing.T) {
	if !haveJQ() {
		t.Skip("the starter extensions need jq 1.7 or later")
	}
	for _, c := range []struct {
		name string
		args []string
	}{
		{"services-pro-10", []string{"services", pro10}},
		{"services-two-scans", []string{"services", pro10, "testdata/scans/compliance.nessus", "testdata/scans/edge-identity.nessus"}},
		{"scope-two-scans", []string{"scope", pro10, "testdata/scans/edge-identity.nessus"}},
		{"filter-host-severity", []string{"filter", "--host", "192.0.2.0/30,192.0.2.20", "--min-severity", "2", pro10}},
		{"filter-cve-where", []string{"filter", "--cve", "cve-2026-0001", "--where", ".target.port > 0", pro10}},
		{"search-ignore-case", []string{"search", "-i", "SELF-SIGNED", pro10}},
		{"search-in-cve", []string{"search", "--in", "cve", "CVE-2026-000[12]", pro10}},
	} {
		c := c
		t.Run(c.name, func(t *testing.T) {
			got := runStarter(t, nil, c.args...)
			wantOut, err := os.ReadFile("testdata/golden/" + c.name + ".jsonl")
			if err != nil {
				t.Fatal(err)
			}
			wantErr, err := os.ReadFile("testdata/golden/" + c.name + ".err")
			if err != nil {
				t.Fatal(err)
			}
			if got.stdout != string(wantOut) {
				t.Errorf("stdout differs from %s.jsonl", c.name)
			}
			wantCode, wantStderr := parseGoldenErr(t, string(wantErr))
			if got.code != wantCode || got.stderr != wantStderr {
				t.Errorf("exit/stderr = %d %q, want %d %q", got.code, got.stderr, wantCode, wantStderr)
			}
		})
	}
}

func TestStarterExtensionsReadAStreamLikeAScan(t *testing.T) {
	if !haveJQ() {
		t.Skip("the starter extensions need jq 1.7 or later")
	}
	stream := runStarter(t, nil, "results", "--raw", "--output", pro10).stdout
	for _, verb := range []string{"services", "scope"} {
		fromStream := runStarter(t, []byte(stream), verb)
		fromScan := runStarter(t, nil, verb, pro10)
		if fromStream.stdout != fromScan.stdout {
			t.Errorf("%s differs between a stream and the scan", verb)
		}
	}
	fromStream := runStarter(t, []byte(stream), "search", "-i", "tls")
	if fromStream.stdout != runStarter(t, nil, "search", "-i", "tls", pro10).stdout || fromStream.stdout == "" {
		t.Error("search differs between a stream and the scan")
	}
}

func TestStarterFiltersPassOtherKindsAndReportBadLines(t *testing.T) {
	if !haveJQ() {
		t.Skip("the starter extensions need jq 1.7 or later")
	}
	finding := `{"kind":"finding","title":"caf\u00e9",  "n":1.0}`
	input := finding + "\nnot json\n\n[1]\n" + runStarter(t, nil, "results", "--raw", pro10).stdout
	for _, args := range [][]string{{"filter", "--check-id", "57582"}, {"search", "Self-Signed"}} {
		got := runStarter(t, []byte(input), args...)
		if got.code != 1 {
			t.Errorf("%v exit = %d, stderr = %q", args, got.code, got.stderr)
		}
		if !strings.HasPrefix(got.stdout, finding+"\n") {
			t.Errorf("%v first line = %q", args, firstLine(got.stdout))
		}
		wantErr := "scanparse-" + args[0] + ": -:2: not a JSON object\nscanparse-" + args[0] + ": -:4: not a JSON object\n"
		if got.stderr != wantErr {
			t.Errorf("%v stderr = %q, want %q", args, got.stderr, wantErr)
		}
		results := 0
		for _, line := range strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n") {
			o, err := jsonobj.ParseObject([]byte(line))
			if err != nil {
				continue
			}
			if kind, _ := jsonobj.AsString(mustGetApp(o, "kind")); kind == "nessus-result" {
				results++
			}
		}
		if results != 3 {
			t.Errorf("%v results = %d, want 3", args, results)
		}
	}
}

func TestStarterScopeAndServicesPreserveUpstreamProblems(t *testing.T) {
	if !haveJQ() {
		t.Skip("the starter extensions need jq 1.7 or later")
	}
	errorRecord := `  {"kind":"problem", "level":"error", "message":"caf\u00e9", "n":1.0}  `
	warning := `{"level":"warning","kind":"problem","extra":{"x":1.00}}`
	results := runStarter(t, nil, "results", "--raw", pro10).stdout
	input := errorRecord + "\n{\"kind\":\"other\"}\n" + results + warning + "\n" + errorRecord + "\n"
	for _, verb := range []string{"scope", "services"} {
		onlyProblems := runStarter(t, []byte(errorRecord+"\n"+warning+"\n"+errorRecord+"\n"), verb)
		if onlyProblems.code != 0 || onlyProblems.stdout != errorRecord+"\n"+warning+"\n"+errorRecord+"\n" || onlyProblems.stderr != "" {
			t.Errorf("%s only problems = %d %q %q", verb, onlyProblems.code, onlyProblems.stdout, onlyProblems.stderr)
		}
		expected := runStarter(t, nil, verb, pro10)
		got := runStarter(t, []byte(input), verb)
		if got.code != 0 || got.stderr != "" {
			t.Errorf("%s = %d %q", verb, got.code, got.stderr)
			continue
		}
		if strings.Count(got.stdout, errorRecord) != 2 || strings.Count(got.stdout, warning) != 1 {
			t.Errorf("%s did not pass the problem records through", verb)
		}
		if goodLines(got.stdout) != goodLines(expected.stdout) {
			t.Errorf("%s good records differ from the scan", verb)
		}
	}
}

func TestStarterFilterPassesUpstreamScanError(t *testing.T) {
	if !haveJQ() {
		t.Skip("the starter extensions need jq 1.7 or later")
	}
	xml, err := os.ReadFile(pro10)
	if err != nil {
		t.Fatal(err)
	}
	source := runStarter(t, xml[:len(xml)-40], "results")
	if source.code != 1 {
		t.Fatalf("source exit = %d", source.code)
	}
	problem := lastLine(source.stdout)
	for _, args := range [][]string{{"filter"}, {"search", "-i", "a"}} {
		got := runStarter(t, []byte(source.stdout), args...)
		if got.code != 0 || lastLine(got.stdout) != problem {
			t.Errorf("%v = %d, last line %q", args, got.code, lastLine(got.stdout))
		}
	}
}

func TestStarterMalformedLinesFollowGoodOutput(t *testing.T) {
	if !haveJQ() {
		t.Skip("the starter extensions need jq 1.7 or later")
	}
	results := runStarter(t, nil, "results", "--raw", pro10).stdout
	first := firstLine(results)
	rest := strings.TrimPrefix(results, first+"\n")
	input := first + "\nnot json\n[1]\n" + rest
	for _, args := range [][]string{{"filter"}, {"search", "-i", "a"}, {"scope"}, {"services"}} {
		expected := runStarter(t, []byte(results), args...)
		if expected.code != 0 {
			t.Errorf("%v baseline = %d %q", args, expected.code, expected.stderr)
			continue
		}
		got := runStarter(t, []byte(input), args...)
		if got.code != 1 {
			t.Errorf("%v exit = %d", args, got.code)
			continue
		}
		lines := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
		if len(lines) < 3 {
			t.Errorf("%v output has %d lines", args, len(lines))
			continue
		}
		good := strings.Join(lines[:len(lines)-2], "\n")
		if good != strings.TrimSuffix(expected.stdout, "\n") {
			t.Errorf("%v good records differ", args)
		}
		for i, line := range lines[len(lines)-2:] {
			o, err := jsonobj.ParseObject([]byte(line))
			if err != nil {
				t.Fatal(err)
			}
			if kind, _ := jsonobj.AsString(mustGetApp(o, "kind")); kind != "problem" {
				t.Errorf("%v trailing record %d is %q", args, i, kind)
			}
			if command, _ := jsonobj.AsString(mustGetApp(o, "command")); command != "scanparse-"+args[0] {
				t.Errorf("%v problem command = %q", args, command)
			}
			if lineNo, _ := jsonobj.AsUint(mustGetApp(o, "line")); lineNo != uint64(2+i) {
				t.Errorf("%v problem line = %d", args, lineNo)
			}
			if message, _ := jsonobj.AsString(mustGetApp(o, "message")); message != "not a JSON object" {
				t.Errorf("%v problem message = %q", args, message)
			}
		}
	}
}

func TestStampedExtensionsWorkAlone(t *testing.T) {
	if !haveJQ() {
		t.Skip("the starter extensions need jq 1.7 or later")
	}
	bin := builtNessie(t)
	dir := t.TempDir()
	if err := copyFile(bin, filepath.Join(dir, "scanparse")); err != nil {
		t.Fatal(err)
	}
	eof := runStarter(t, nil, "services", pro10).stdout
	for _, verb := range []string{"filter", "search", "services", "scope"} {
		out, err := exec.Command("scripts/stamp-extension.sh", "extensions/scanparse-"+verb, "9.8.7").Output()
		if err != nil {
			t.Fatalf("%s: %v", verb, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "scanparse-"+verb), out, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) result {
		cmd := exec.Command(filepath.Join(dir, "scanparse"), args...)
		cmd.Env = append(os.Environ(), "PATH="+dir+":/usr/bin:/bin", "NO_COLOR=1")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			exit, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatal(err)
			}
			code = exit.ExitCode()
		}
		return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
	}
	if got := run("services", pro10); got.code != 0 || got.stdout != eof {
		t.Errorf("stamped services = %d %q", got.code, got.stdout)
	}
	if got := run("filter", "--describe"); !strings.Contains(got.stdout, `"version":"9.8.7"`) {
		t.Errorf("stamped describe = %q", got.stdout)
	}
	problem := ` {"kind":"problem","level":"error","message":"caf\u00e9","n":1.0} `
	for _, args := range [][]string{{"scope"}, {"services"}, {"filter"}, {"search", "test"}} {
		cmd := exec.Command(filepath.Join(dir, "scanparse"), args...)
		cmd.Env = append(os.Environ(), "PATH="+dir+":/usr/bin:/bin", "NO_COLOR=1")
		cmd.Stdin = strings.NewReader(problem + "\n")
		out, err := cmd.Output()
		if err != nil {
			t.Errorf("%v: %v", args, err)
			continue
		}
		if string(out) != problem+"\n" {
			t.Errorf("%v output = %q", args, out)
		}
	}
}

func copyFile(from, to string) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return os.WriteFile(to, data, 0o755)
}

func TestStarterUsageErrorsExitTwo(t *testing.T) {
	if !haveJQ() {
		t.Skip("the starter extensions need jq 1.7 or later")
	}
	for _, args := range [][]string{
		{"filter", "--port", "22,abc"},
		{"filter", "--min-severity", "5"},
		{"filter", "--where", ".port >"},
		{"filter", "--bogus"},
		{"search"},
		{"search", "("},
		{"services", "--bogus"},
	} {
		got := runStarter(t, nil, args...)
		if got.code != 2 || !strings.HasPrefix(got.stderr, "scanparse-"+args[0]+": ") {
			t.Errorf("%v = %d %q", args, got.code, got.stderr)
		}
	}
}

func TestStarterExtensionsDescribeThemselvesWithoutJQ(t *testing.T) {
	for _, verb := range []string{"filter", "search", "services", "scope"} {
		cmd := exec.Command(filepath.Join("extensions", "scanparse-"+verb), "--describe")
		cmd.Env = append(os.Environ(), "PATH=/usr/bin/nonexistent:/bin")
		out, err := cmd.Output()
		if err != nil {
			continue
		}
		o, err := jsonobj.ParseObject(out)
		if err != nil {
			t.Errorf("%s --describe: %v", verb, err)
			continue
		}
		if output, _ := jsonobj.AsString(mustGetApp(o, "output")); output != "records" {
			t.Errorf("%s output = %q", verb, output)
		}
		if version, _ := jsonobj.AsString(mustGetApp(o, "version")); version != "0.0.0-dev" {
			t.Errorf("%s version = %q", verb, version)
		}
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func lastLine(s string) string {
	s = strings.TrimSuffix(s, "\n")
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

func goodLines(s string) string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if line == "" {
			continue
		}
		o, err := jsonobj.ParseObject([]byte(line))
		if err != nil {
			continue
		}
		if kind, _ := jsonobj.AsString(mustGetApp(o, "kind")); kind != "problem" {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// services --plain leaves the record world: one host:port per service and
// upstream problems on stderr only (D5, P3.7).
func TestStarterServicesPlain(t *testing.T) {
	if !haveJQ() {
		t.Skip("the starter extensions need jq 1.7 or later")
	}
	got := runStarter(t, nil, "services", "--plain", pro10)
	if got.code != 0 || got.stderr != "" {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}
	if got.stdout != golden(t, "services-pro-10.plain") {
		t.Errorf("stdout differs\n--- got\n%s\n--- want\n%s", got.stdout, golden(t, "services-pro-10.plain"))
	}
	problem := `{"kind":"problem","path":"a","line":2,"rule":"r","level":"error","message":"upstream trouble","command":"up"}` + "\n"
	got = runStarter(t, []byte(problem), "services", "--plain")
	if got.code != 0 || got.stdout != "" || !strings.Contains(got.stderr, "upstream trouble") {
		t.Errorf("problem: exit %d, stdout %q, stderr %q", got.code, got.stdout, got.stderr)
	}
}
