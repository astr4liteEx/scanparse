package app

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestExtensionHelper is the process the extension tests start, so an
// extension can replace it through syscall.Exec as it does in production.
func TestExtensionHelper(t *testing.T) {
	if os.Getenv("SCANPARSE_APP_HELPER") != "1" {
		return
	}
	var args []string
	if raw := os.Getenv("SCANPARSE_APP_ARGS"); raw != "" {
		args = strings.Split(raw, "\x1f")
	}
	os.Exit(Run(context.Background(), args, os.Stdin, os.Stdout, os.Stderr))
}

// extDir is one of the test extension folders.
func extDir(name string) string {
	dir, err := filepath.Abs(filepath.Join("testdata", "ext", name))
	if err != nil {
		panic(err)
	}
	return dir
}

// extensionPath is PATH with the test folders first, then sh and cat.
func extensionPath(dirs ...string) string {
	var parts []string
	for _, d := range dirs {
		parts = append(parts, extDir(d))
	}
	return strings.Join(append(parts, "/usr/bin", "/bin"), ":")
}

// invokeExtension starts the helper process, which runs scanparse with args.
func invokeExtension(t *testing.T, path string, stdin []byte, args ...string) result {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestExtensionHelper$")
	cmd.Env = append(os.Environ(),
		"SCANPARSE_APP_HELPER=1",
		"SCANPARSE_APP_ARGS="+strings.Join(args, "\x1f"),
		"PATH="+path,
		"NO_COLOR=1",
	)
	cmd.Env = removeEnv(cmd.Env, "ECHO_EXIT", "ECHO_STDIN", "SCANPARSE_BIN")
	cmd.Stdin = strings.NewReader(string(stdin))
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if !stringsAsError(err, &exit) {
			t.Fatal(err)
		}
		code = exit.ExitCode()
	}
	return result{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func stringsAsError(err error, target **exec.ExitError) bool {
	if exit, ok := err.(*exec.ExitError); ok {
		*target = exit
		return true
	}
	return false
}

func removeEnv(env []string, keys ...string) []string {
	out := env[:0]
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		drop := false
		for _, k := range keys {
			if name == k {
				drop = true
			}
		}
		if !drop {
			out = append(out, kv)
		}
	}
	return out
}

func TestExtensionsRunTheFirstOnPathWithArgumentsAndNessieBin(t *testing.T) {
	got := invokeExtension(t, extensionPath("a", "b"), nil, "echo", "x", "--flag", "-")
	if got.code != 0 {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	if !strings.HasPrefix(got.stdout, "{\"kind\":\"scope\",\"id\":\"1\",\"host\":\"a x --flag -\"}\n") {
		t.Fatalf("stdout = %q", got.stdout)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.stderr, "SCANPARSE_BIN="+self) {
		t.Fatalf("stderr = %q, want SCANPARSE_BIN=%s", got.stderr, self)
	}
	rest := invokeExtension(t, extensionPath("b", "a"), nil, "echo")
	if !strings.Contains(rest.stdout, `"host":"b"`) {
		t.Fatalf("later folder ran first: %q", rest.stdout)
	}
}

func TestExtensionsPassStdinAndTheExitCodeThrough(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestExtensionHelper$")
	cmd.Env = append(os.Environ(),
		"SCANPARSE_APP_HELPER=1",
		"SCANPARSE_APP_ARGS=echo",
		"PATH="+extensionPath("a"),
		"ECHO_STDIN=1",
		"ECHO_EXIT=3",
	)
	cmd.Env = removeEnv(cmd.Env, "SCANPARSE_BIN")
	cmd.Stdin = strings.NewReader("piped in\n")
	out, err := cmd.Output()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 3 {
		t.Fatalf("err = %v, want exit 3", err)
	}
	if !strings.HasSuffix(string(out), "piped in\n") {
		t.Fatalf("stdout = %q", out)
	}
}

func TestBuiltinsWinAndUnknownVerbsAreUsageErrors(t *testing.T) {
	got := invokeExtension(t, extensionPath("b"), nil, "results", "testdata/scans/compliance.nessus")
	if got.code != 0 || !strings.HasPrefix(got.stdout, `{"kind":"observation"`) {
		t.Fatalf("built-in results = %d %q", got.code, got.stdout)
	}
	got = invokeExtension(t, extensionPath("a"), nil, "nope")
	if got.code != 2 || !strings.Contains(got.stderr, "nope") {
		t.Fatalf("unknown verb = %d %q", got.code, got.stderr)
	}
	if got := invokeExtension(t, extensionPath("a"), nil, "noexec"); got.code != 2 {
		t.Fatalf("non-executable extension exit = %d", got.code)
	}
	// A relative PATH entry is ignored, as report does.
	cmd := exec.Command(os.Args[0], "-test.run=^TestExtensionHelper$")
	cmd.Env = append(os.Environ(), "SCANPARSE_APP_HELPER=1", "SCANPARSE_APP_ARGS=echo",
		"PATH=testdata/ext/a:/usr/bin:/bin")
	cmd.Env = removeEnv(cmd.Env, "SCANPARSE_BIN")
	if err := cmd.Run(); err == nil {
		t.Fatal("relative PATH entry found an extension")
	}
}

func TestHelpJSONListsBuiltinsThenExtensions(t *testing.T) {
	got := invokeExtension(t, extensionPath("a", "b"), nil, "help", "--json", "--all")
	if got.code != 0 {
		t.Fatalf("exit = %d, stderr = %q", got.code, got.stderr)
	}
	lines := strings.Split(strings.TrimSuffix(got.stdout, "\n"), "\n")
	var names []string
	var echo, shadowed string
	for _, line := range lines {
		if strings.Contains(line, `"source":"builtin"`) {
			names = append(names, field(line, "name"))
		}
		if strings.Contains(line, `"name":"echo"`) {
			echo = line
		}
		if strings.Contains(line, `"name":"results"`) && strings.Contains(line, `"source":"extension"`) {
			shadowed = line
		}
	}
	if len(names) < 3 || names[0] != "results" || names[1] != "hosts" || names[2] != "scan" {
		t.Fatalf("built-in order = %v", names)
	}
	if !strings.Contains(echo, `"source":"extension"`) || !strings.Contains(echo, `"version":"9.9.9"`) ||
		!strings.Contains(echo, `"summary":"Echo for tests"`) || !strings.HasSuffix(field(echo, "path"), "testdata/ext/a/scanparse-echo") {
		t.Fatalf("echo record = %s", echo)
	}
	if !strings.Contains(shadowed, `"shadowed":true`) {
		t.Fatalf("shadowed results record = %s", shadowed)
	}
}

// field returns a JSON string member from one record, for simple assertions.
func field(line, key string) string {
	marker := `"` + key + `":"`
	i := strings.Index(line, marker)
	if i < 0 {
		return ""
	}
	rest := line[i+len(marker):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		return ""
	}
	return rest[:j]
}

func TestHelpListsAnExtensionThatWontDescribeItself(t *testing.T) {
	got := invokeExtension(t, extensionPath("c"), nil, "help", "--json")
	if got.code != 0 || !strings.Contains(got.stdout, `"name":"slow","source":"extension"`) {
		t.Fatalf("help = %d %q", got.code, got.stdout)
	}
}

func TestHelpForOneVerb(t *testing.T) {
	got := invokeExtension(t, extensionPath("a"), nil, "help", "diff")
	if got.code != 0 || !strings.Contains(got.stdout, "Compare two scans") {
		t.Fatalf("help diff = %d %q", got.code, got.stdout)
	}
}

func TestCompletesVerbsAndForwardsToExtensions(t *testing.T) {
	got := invokeExtension(t, extensionPath("a"), nil, "__complete", "e")
	if !strings.Contains(got.stdout, "echo\tEcho for tests\n") || !strings.HasSuffix(got.stdout, ":4\n") {
		t.Fatalf("verb completion = %q", got.stdout)
	}
	got = invokeExtension(t, extensionPath("a"), nil, "__complete", "diff", "--o")
	if !strings.Contains(got.stdout, "--output\tInclude each Result's plugin_output") {
		t.Fatalf("flag completion = %q", got.stdout)
	}
	got = invokeExtension(t, extensionPath("a"), nil, "__complete", "echo", "")
	if got.stdout != "from-echo\ta candidate\n:4\n" {
		t.Fatalf("extension completion = %q", got.stdout)
	}
}

func TestExtensionsReceiveSigtermAndExitLikeAShell(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestExtensionHelper$")
	cmd.Env = append(os.Environ(), "SCANPARSE_APP_HELPER=1", "SCANPARSE_APP_ARGS=wait", "PATH="+extensionPath("a"))
	cmd.Env = removeEnv(cmd.Env, "SCANPARSE_BIN")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(stderr)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("ready line: %v", err)
		}
		if strings.Contains(line, "No sandbox is claimed") {
			continue
		}
		if line != "ready\n" {
			t.Fatalf("ready line = %q", line)
		}
		break
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("exit = %v, want SIGTERM", err)
		}
		status, ok := exit.ProcessState.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
			t.Fatalf("exit = %v, want SIGTERM", err)
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("extension did not exit after SIGTERM")
	}
}
