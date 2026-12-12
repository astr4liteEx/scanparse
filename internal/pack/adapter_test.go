package pack

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/astr4liteEx/scanparse/internal/diag"
)

func adapterPack(command string) *Pack {
	return &Pack{
		ID:           "acme",
		Input:        "xml",
		Capabilities: Capabilities{Stream: true},
		Adapter: &Adapter{
			Command:        command,
			Protocol:       AdapterProtocol,
			TimeoutMS:      5000,
			MaxStdoutBytes: 256 << 20,
			MaxLineBytes:   16 << 20,
			MaxProblems:    1000,
		},
	}
}

func testScript(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "scanparse-adapter-acme")
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return path
}

func testState(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
}

func TestAdapterDescribeHappyPathAndCache(t *testing.T) {
	testState(t)
	marker := filepath.Join(t.TempDir(), "ran")
	script := testScript(t, fmt.Sprintf(`#!/bin/sh
echo ran >> %q
[ "$1" = "--describe" ] || exit 2
[ -z "$SECRET_TOKEN" ] || exit 4
[ "$TZ" = "UTC" ] || exit 5
[ "$(pwd)" = "$HOME" ] || exit 6
printf '%%s\n' '{"protocol":"scanparse-adapter/1","scanner":"acme","version":"1.0.0","summary":"fake","emits":["observation","problem"]}'
`, marker))
	t.Setenv("SECRET_TOKEN", "do-not-pass")
	p := adapterPack(filepath.Base(script))
	desc, err := p.DescribeAdapter()
	if err != nil {
		t.Fatalf("DescribeAdapter: %v", err)
	}
	if desc.Protocol != AdapterProtocol || desc.Scanner != "acme" || desc.Version != "1.0.0" {
		t.Fatalf("describe = %+v", desc)
	}
	if _, err := p.DescribeAdapter(); err != nil {
		t.Fatalf("cached DescribeAdapter: %v", err)
	}
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), "ran") != 1 {
		t.Fatalf("adapter was not cached: %q", data)
	}
}

func TestAdapterDescribeRejectsBadAnswers(t *testing.T) {
	testState(t)
	tests := []struct {
		name string
		body string
		want string
	}{
		{"protocol", `#!/bin/sh
printf '%s\n' '{"protocol":"scanparse-adapter/2","scanner":"acme","version":"1.0.0","emits":["observation"]}'`, "protocol"},
		{"scanner", `#!/bin/sh
printf '%s\n' '{"protocol":"scanparse-adapter/1","scanner":"other","version":"1.0.0","emits":["observation"]}'`, "scanner"},
		{"kind", `#!/bin/sh
printf '%s\n' '{"protocol":"scanparse-adapter/1","scanner":"acme","version":"1.0.0","emits":["nessus-result"]}'`, "capabilities do not allow"},
		{"two lines", `#!/bin/sh
printf '{"protocol":"scanparse-adapter/1","scanner":"acme","version":"1.0.0","emits":["observation"]}\n{}\n'`, "one line"},
		{"exit", `#!/bin/sh
exit 1`, "exited"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := testScript(t, tt.body)
			p := adapterPack(filepath.Base(script))
			_, err := p.DescribeAdapter()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestAdapterDescribeRejectsOversizedAnswer(t *testing.T) {
	testState(t)
	script := testScript(t, `#!/bin/sh
head -c 1100000 /dev/zero | tr '\0' 'a'
printf '\n'
`)
	p := adapterPack(filepath.Base(script))
	_, err := p.DescribeAdapter()
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("error = %v", err)
	}
}

func TestAdapterDescribeTimeoutKillsProcessGroup(t *testing.T) {
	testState(t)
	pidFile := filepath.Join(t.TempDir(), "pid")
	script := testScript(t, fmt.Sprintf(`#!/bin/sh
sleep 30 &
echo $! > %q
wait
`, pidFile))
	p := adapterPack(filepath.Base(script))
	start := time.Now()
	_, err := p.DescribeAdapter()
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("describe took %s", elapsed)
	}
	assertProcessGone(t, pidFile)
}

func TestAdapterRunHappyPath(t *testing.T) {
	testState(t)
	script := testScript(t, `#!/bin/sh
[ "$1" = "--parse" ] || exit 2
[ "$2" = "--scanner" ] || exit 2
[ "$3" = "acme" ] || exit 2
[ "$4" = "--input" ] || exit 2
[ "$5" = "xml" ] || exit 2
cat >/dev/null
echo 'adapter noticed a thing' >&2
printf '%s\n' '{"kind":"observation","schema_version":1,"scanner":"acme","check_id":"A-1","title":"Fake finding","target":{"host":"192.0.2.10"},"severity":"low","x-note":"kept"}'
printf '%s\n' '{"kind":"problem","schema_version":1,"rule":"input","level":"warning","message":"skipped one"}'
`)
	p := adapterPack(filepath.Base(script))
	var out, logs bytes.Buffer
	d := diag.New(&logs)
	run := p.RunAdapter(&out, "scan.xml", strings.NewReader("<scan/>"), map[string]bool{"observation": true}, d, &logs)
	if run.Code != 0 || run.Exit != 0 {
		t.Fatalf("run = %+v, logs=%s", run, logs.String())
	}
	if !strings.Contains(out.String(), `"x-note":"kept"`) {
		t.Fatalf("output = %s", out.String())
	}
	if !strings.Contains(logs.String(), "scanparse: acme: adapter noticed a thing") {
		t.Fatalf("stderr = %q", logs.String())
	}
	if len(d.Problems()) != 1 || d.Problems()[0].Level != "warning" {
		t.Fatalf("problems = %+v", d.Problems())
	}
}

func TestAdapterRunProtocolFailures(t *testing.T) {
	testState(t)
	tests := []struct {
		name string
		line string
		rule string
	}{
		{"malformed", `{"kind":`, "adapter.protocol"},
		{"not object", `[]`, "adapter.protocol"},
		{"wrong scanner", `{"kind":"observation","scanner":"other","check_id":"A","title":"T","target":{"host":"h"}}`, "adapter.protocol"},
		{"unknown member", `{"kind":"observation","scanner":"acme","check_id":"A","title":"T","target":{"host":"h"},"unknown":1}`, "adapter.protocol"},
		{"lossless", `{"kind":"nessus-result"}`, "adapter.protocol"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := testScript(t, fmt.Sprintf("#!/bin/sh\ncat >/dev/null\nprintf '%%s\\n' %q\n", tt.line))
			p := adapterPack(filepath.Base(script))
			var out bytes.Buffer
			d := diag.New(&bytes.Buffer{})
			run := p.RunAdapter(&out, "scan.xml", strings.NewReader(""), nil, d, &bytes.Buffer{})
			if run.Code != 3 || run.Err == nil {
				t.Fatalf("run = %+v", run)
			}
			if len(d.Problems()) == 0 || d.Problems()[0].Rule != tt.rule {
				t.Fatalf("problems = %+v", d.Problems())
			}
		})
	}
}

func TestAdapterRunDropsInvalidRecordAndExitsOne(t *testing.T) {
	testState(t)
	script := testScript(t, `#!/bin/sh
cat >/dev/null
printf '%s\n' '{"kind":"observation","scanner":"acme","check_id":"A"}'
`)
	p := adapterPack(filepath.Base(script))
	var out bytes.Buffer
	d := diag.New(&bytes.Buffer{})
	run := p.RunAdapter(&out, "scan.xml", strings.NewReader(""), nil, d, &bytes.Buffer{})
	if run.Code != 1 || out.Len() != 0 {
		t.Fatalf("run = %+v, out = %s", run, out.String())
	}
	if len(d.Problems()) != 1 || d.Problems()[0].Rule != "adapter.record" {
		t.Fatalf("problems = %+v", d.Problems())
	}
}

func TestAdapterRunExitCodes(t *testing.T) {
	testState(t)
	tests := []struct {
		name     string
		body     string
		wantCode int
		wantExit int
	}{
		{"exit 1", "#!/bin/sh\ncat >/dev/null\nexit 1\n", 1, 1},
		{"exit 2", "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"kind\":\"observation\",\"scanner\":\"acme\",\"check_id\":\"A\",\"title\":\"T\",\"target\":{\"host\":\"h\"}}'\nexit 2\n", 3, 2},
		{"exit 3", "#!/bin/sh\ncat >/dev/null\nexit 3\n", 3, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := testScript(t, tt.body)
			p := adapterPack(filepath.Base(script))
			var out bytes.Buffer
			d := diag.New(&bytes.Buffer{})
			run := p.RunAdapter(&out, "scan.xml", strings.NewReader(""), nil, d, &bytes.Buffer{})
			if run.Code != tt.wantCode || run.Exit != tt.wantExit {
				t.Fatalf("run = %+v, want code %d exit %d", run, tt.wantCode, tt.wantExit)
			}
		})
	}
}

func TestAdapterRunTimeAndSizeLimits(t *testing.T) {
	testState(t)
	t.Run("timeout kills group", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "pid")
		script := testScript(t, fmt.Sprintf(`#!/bin/sh
sleep 30 &
echo $! > %q
wait
`, pidFile))
		p := adapterPack(filepath.Base(script))
		p.Adapter.TimeoutMS = 1000
		d := diag.New(&bytes.Buffer{})
		start := time.Now()
		run := p.RunAdapter(&bytes.Buffer{}, "scan.xml", strings.NewReader(""), nil, d, &bytes.Buffer{})
		if run.Code != 3 {
			t.Fatalf("run = %+v", run)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("run took %s", elapsed)
		}
		if len(d.Problems()) == 0 || d.Problems()[0].Rule != "adapter.timeout" {
			t.Fatalf("problems = %+v", d.Problems())
		}
		assertProcessGone(t, pidFile)
	})
	t.Run("line cap", func(t *testing.T) {
		script := testScript(t, `#!/bin/sh
cat >/dev/null
head -c 2048 /dev/zero | tr '\0' 'a'
printf '\n'
`)
		p := adapterPack(filepath.Base(script))
		p.Adapter.MaxLineBytes = 1024
		d := diag.New(&bytes.Buffer{})
		run := p.RunAdapter(&bytes.Buffer{}, "scan.xml", strings.NewReader(""), nil, d, &bytes.Buffer{})
		if run.Code != 3 || len(d.Problems()) == 0 || d.Problems()[0].Rule != "adapter.output" {
			t.Fatalf("run = %+v problems = %+v", run, d.Problems())
		}
	})
	t.Run("stdout cap", func(t *testing.T) {
		script := testScript(t, `#!/bin/sh
cat >/dev/null
yes '' | head -c 1100000
`)
		p := adapterPack(filepath.Base(script))
		p.Adapter.MaxStdoutBytes = 1 << 20
		d := diag.New(&bytes.Buffer{})
		run := p.RunAdapter(&bytes.Buffer{}, "scan.xml", strings.NewReader(""), nil, d, &bytes.Buffer{})
		if run.Code != 3 || len(d.Problems()) == 0 || d.Problems()[0].Rule != "adapter.output" {
			t.Fatalf("run = %+v problems = %+v", run, d.Problems())
		}
	})
}

func TestAdapterRunBoundsStderr(t *testing.T) {
	testState(t)
	script := testScript(t, `#!/bin/sh
cat >/dev/null
head -c 1200000 /dev/zero | tr '\0' 'e' >&2
`)
	p := adapterPack(filepath.Base(script))
	var logs bytes.Buffer
	d := diag.New(&bytes.Buffer{})
	run := p.RunAdapter(&bytes.Buffer{}, "scan.xml", strings.NewReader(""), nil, d, &logs)
	if run.Code != 0 {
		t.Fatalf("run = %+v", run)
	}
	if logs.Len() > stderrTotalMax+1024 {
		t.Fatalf("forwarded stderr = %d bytes", logs.Len())
	}
	found := false
	for _, problem := range d.Problems() {
		if strings.Contains(problem.Message, "stderr was truncated") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no truncation warning: %+v", d.Problems())
	}
}

func TestAdapterRunMissingCommand(t *testing.T) {
	testState(t)
	p := adapterPack("scanparse-adapter-does-not-exist")
	d := diag.New(&bytes.Buffer{})
	run := p.RunAdapter(&bytes.Buffer{}, "scan.xml", strings.NewReader(""), nil, d, &bytes.Buffer{})
	if run.Code != 3 || len(d.Problems()) == 0 || d.Problems()[0].Rule != "adapter.exit" {
		t.Fatalf("run = %+v problems = %+v", run, d.Problems())
	}
}

func assertProcessGone(t *testing.T, pidFile string) {
	t.Helper()
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatalf("pid = %q", data)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err == syscall.ESRCH {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("adapter child %d survived process-group kill", pid)
}
