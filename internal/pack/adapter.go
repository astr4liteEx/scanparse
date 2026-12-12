package pack

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/astr4liteEx/scanparse/internal/diag"
)

// AdapterProtocol is the only executable-adapter protocol scanparse speaks.
const AdapterProtocol = "scanparse-adapter/1"

const (
	describeTimeout  = 2 * time.Second
	describeMaxBytes = 1 << 20
	stderrLineMax    = 64 << 10
	stderrTotalMax   = 1 << 20
)

// AdapterDescription is a validated `--describe` answer. Unknown members are
// ignored by the decoder and are never passed to a child process.
type AdapterDescription struct {
	Protocol     string         `json:"protocol"`
	Scanner      string         `json:"scanner"`
	Version      string         `json:"version"`
	Summary      string         `json:"summary,omitempty"`
	Input        []string       `json:"input,omitempty"`
	Emits        []string       `json:"emits"`
	Capabilities Capabilities   `json:"capabilities,omitempty"`
	Limits       map[string]any `json:"limits,omitempty"`
}

// AdapterRun is the outcome of one adapter parse. Exit is the raw adapter exit
// code (-1 when it was killed), and Code is scanparse's outcome.
type AdapterRun struct {
	Exit int
	Code int
	Err  error
}

// DescribeAdapter runs the bounded protocol handshake. A successful answer is
// cached by executable path, size and modification time.
func (p *Pack) DescribeAdapter() (AdapterDescription, error) {
	if p.Adapter == nil {
		return AdapterDescription{}, fmt.Errorf("not an adapter pack")
	}
	command, err := exec.LookPath(p.Adapter.Command)
	if err != nil {
		return AdapterDescription{}, fmt.Errorf("adapter command %q is not on PATH", p.Adapter.Command)
	}
	if desc, ok := readCachedDescription(command, p.ID); ok {
		if err := p.validateDescription(desc); err == nil {
			return desc, nil
		}
	}
	desc, err := runDescribe(command)
	if err != nil {
		return AdapterDescription{}, err
	}
	if err := p.validateDescription(desc); err != nil {
		return AdapterDescription{}, err
	}
	writeCachedDescription(command, p.ID, desc)
	return desc, nil
}

func (p *Pack) validateDescription(desc AdapterDescription) error {
	switch {
	case desc.Protocol != AdapterProtocol:
		return fmt.Errorf("adapter protocol is %q, not %s", desc.Protocol, AdapterProtocol)
	case desc.Scanner != p.ID:
		return fmt.Errorf("adapter scanner is %q, not the pack id %q", desc.Scanner, p.ID)
	case strings.TrimSpace(desc.Version) == "":
		return fmt.Errorf("adapter --describe has no version")
	case len(desc.Emits) == 0:
		return fmt.Errorf("adapter --describe has no emits")
	}
	allowed := p.adapterKinds()
	seen := map[string]bool{}
	for _, kind := range desc.Emits {
		if seen[kind] {
			return fmt.Errorf("adapter --describe repeats kind %q", kind)
		}
		seen[kind] = true
		if !allowed[kind] {
			return fmt.Errorf("adapter --describe emits %q, which the pack's capabilities do not allow", kind)
		}
	}
	return nil
}

func runDescribe(command string) (AdapterDescription, error) {
	dir, err := adapterTempDir()
	if err != nil {
		return AdapterDescription{}, err
	}
	defer os.RemoveAll(dir)
	cmd := exec.Command(command, "--describe")
	cmd.Dir = dir
	cmd.Env = adapterEnv(dir)
	cmd.Stdin = nil
	cmd.Stderr = io.Discard
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return AdapterDescription{}, err
	}
	if err := startAdapter(cmd); err != nil {
		return AdapterDescription{}, err
	}
	var timedOut atomic.Bool
	timer := time.AfterFunc(describeTimeout, func() {
		timedOut.Store(true)
		killAdapterGroup(cmd)
	})
	defer timer.Stop()

	data, readErr := io.ReadAll(io.LimitReader(stdout, describeMaxBytes+1))
	if readErr != nil {
		killAdapterGroup(cmd)
		_ = cmd.Wait()
		return AdapterDescription{}, readErr
	}
	tooLarge := len(data) > describeMaxBytes
	if tooLarge {
		killAdapterGroup(cmd)
	}
	waitErr := cmd.Wait()
	if timedOut.Load() {
		return AdapterDescription{}, fmt.Errorf("adapter --describe timed out after %s", describeTimeout)
	}
	if tooLarge {
		return AdapterDescription{}, fmt.Errorf("adapter --describe answer is larger than %d bytes", describeMaxBytes)
	}
	if waitErr != nil {
		return AdapterDescription{}, fmt.Errorf("adapter --describe exited non-zero: %v", waitErr)
	}
	return parseDescribeAnswer(data)
}

func parseDescribeAnswer(data []byte) (AdapterDescription, error) {
	data = bytes.TrimSuffix(data, []byte("\n"))
	data = bytes.TrimSuffix(data, []byte("\r"))
	if len(data) == 0 {
		return AdapterDescription{}, fmt.Errorf("adapter --describe printed nothing")
	}
	if bytes.ContainsAny(data, "\r\n") {
		return AdapterDescription{}, fmt.Errorf("adapter --describe answer is not one line")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var desc AdapterDescription
	if err := dec.Decode(&desc); err != nil {
		return AdapterDescription{}, fmt.Errorf("adapter --describe is not JSON: %w", err)
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return AdapterDescription{}, fmt.Errorf("adapter --describe has trailing %v", tok)
		}
		return AdapterDescription{}, err
	}
	return desc, nil
}

// RunAdapter executes the adapter parse protocol. Records of a kind the caller
// does not accept are validated but not written; problem records always go to
// the diagnostic stream. A protocol failure returns Code 3.
func (p *Pack) RunAdapter(w io.Writer, path string, src io.Reader, accept map[string]bool, d *diag.Diag, stderr io.Writer) AdapterRun {
	fail := func(rule, message string) AdapterRun {
		d.ErrorRule(diag.Path(path), rule, message)
		return AdapterRun{Exit: -1, Code: 3, Err: fmt.Errorf("%s: %s", rule, message)}
	}
	a := p.Adapter
	if a == nil {
		return fail("adapter.protocol", "pack has no adapter")
	}
	command, err := exec.LookPath(a.Command)
	if err != nil {
		return fail("adapter.exit", fmt.Sprintf("adapter command %q is not on PATH", a.Command))
	}
	dir, err := adapterTempDir()
	if err != nil {
		return fail("adapter.exit", err.Error())
	}
	defer os.RemoveAll(dir)

	cmd := exec.Command(command, "--parse", "--scanner", p.ID, "--input", p.Input)
	cmd.Dir = dir
	cmd.Env = adapterEnv(dir)
	cmd.Stdin = src
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fail("adapter.exit", err.Error())
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return fail("adapter.exit", err.Error())
	}
	if err := startAdapter(cmd); err != nil {
		return fail("adapter.exit", fmt.Sprintf("can't start adapter: %v", err))
	}

	type stderrResult struct {
		data      []byte
		truncated bool
	}
	stderrCh := make(chan stderrResult, 1)
	go func() {
		data, truncated := readBounded(stderrPipe, stderrTotalMax)
		stderrCh <- stderrResult{data: data, truncated: truncated}
	}()

	deadline := time.Duration(a.TimeoutMS) * time.Millisecond
	var timedOut atomic.Bool
	timer := time.AfterFunc(deadline, func() {
		timedOut.Store(true)
		killAdapterGroup(cmd)
	})
	defer timer.Stop()

	reader := bufio.NewReaderSize(stdout, 64<<10)
	var total int64
	var records, problems int
	var fatalRule, fatalMessage string
	for fatalRule == "" {
		line, n, tooLong, readErr := readAdapterLine(reader, int64(a.MaxLineBytes))
		total += n
		switch {
		case total > a.MaxStdoutBytes:
			fatalRule, fatalMessage = "adapter.output", fmt.Sprintf("adapter stdout is larger than %d bytes", a.MaxStdoutBytes)
			killAdapterGroup(cmd)
		case tooLong:
			fatalRule, fatalMessage = "adapter.output", fmt.Sprintf("adapter line is longer than %d bytes", a.MaxLineBytes)
			killAdapterGroup(cmd)
		}
		if fatalRule != "" {
			break
		}
		if len(line) > 0 {
			text := bytes.TrimSpace(line)
			if len(text) > 0 {
				kind, rule, message := p.handleAdapterLine(w, path, text, accept, d, &problems)
				switch kind {
				case lineRecord:
					records++
				case lineFatal:
					fatalRule, fatalMessage = rule, message
					killAdapterGroup(cmd)
				}
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				fatalRule, fatalMessage = "adapter.output", "can't read adapter stdout: "+readErr.Error()
				killAdapterGroup(cmd)
			}
			break
		}
	}
	waitErr := cmd.Wait()
	timer.Stop()
	result := <-stderrCh
	if stderr != nil {
		forwardAdapterStderr(stderr, p.ID, result.data)
	}
	if result.truncated {
		d.WarningProblem(diag.Path(path), "adapter stderr was truncated")
	}
	if fatalRule != "" {
		d.ErrorRule(diag.Path(path), fatalRule, fatalMessage)
		return AdapterRun{Exit: -1, Code: 3, Err: fmt.Errorf("%s: %s", fatalRule, fatalMessage)}
	}
	if timedOut.Load() {
		message := fmt.Sprintf("adapter timed out after %s", deadline)
		d.ErrorRule(diag.Path(path), "adapter.timeout", message)
		return AdapterRun{Exit: -1, Code: 3, Err: fmt.Errorf("adapter.timeout: %s", message)}
	}
	exit := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			return fail("adapter.exit", fmt.Sprintf("adapter failed: %v", waitErr))
		}
		exit = exitErr.ExitCode()
	}
	switch exit {
	case 0:
		if d.Failed() {
			return AdapterRun{Exit: 0, Code: 1}
		}
		return AdapterRun{Exit: 0, Code: 0}
	case 1:
		d.MarkFailed()
		return AdapterRun{Exit: 1, Code: 1}
	case 2, 3:
		message := fmt.Sprintf("adapter exited %d", exit)
		if records > 0 {
			message += " after emitting records"
		}
		d.ErrorRule(diag.Path(path), "adapter.exit", message)
		return AdapterRun{Exit: exit, Code: 3, Err: fmt.Errorf("adapter.exit: %s", message)}
	default:
		message := fmt.Sprintf("adapter exited with status %d", exit)
		d.ErrorRule(diag.Path(path), "adapter.exit", message)
		return AdapterRun{Exit: exit, Code: 3, Err: fmt.Errorf("adapter.exit: %s", message)}
	}
}

const (
	lineRecord = iota
	lineFatal
)

func (p *Pack) handleAdapterLine(w io.Writer, path string, text []byte, accept map[string]bool, d *diag.Diag, problems *int) (int, string, string) {
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return lineFatal, "adapter.protocol", "invalid JSON: " + err.Error()
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return lineFatal, "adapter.protocol", fmt.Sprintf("trailing %v after the record", tok)
		}
		return lineFatal, "adapter.protocol", err.Error()
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return lineFatal, "adapter.protocol", "adapter output line is not a JSON object"
	}
	kind, _ := obj["kind"].(string)
	if kind == "" {
		return lineFatal, "adapter.protocol", "adapter record has no kind"
	}
	if !p.adapterKinds()[kind] {
		return lineFatal, "adapter.protocol", fmt.Sprintf("adapter kind %q is not allowed by the pack", kind)
	}
	if kind == "problem" {
		if err := checkAdapterMembers(kind, obj); err != nil {
			return lineFatal, "adapter.protocol", err.Error()
		}
		problem, err := adapterProblem(obj, path)
		if err != nil {
			return lineFatal, "adapter.protocol", err.Error()
		}
		*problems++
		if *problems > p.Adapter.MaxProblems {
			return lineFatal, "adapter.output", fmt.Sprintf("adapter emitted more than %d problems", p.Adapter.MaxProblems)
		}
		loc := problemLoc(problem)
		if problem.Level == "warning" {
			d.WarningProblemRule(loc, problem.Rule, problem.Message)
		} else {
			d.ErrorRule(loc, problem.Rule, problem.Message)
		}
		return lineRecord, "", ""
	}
	if err := checkAdapterMembers(kind, obj); err != nil {
		return lineFatal, "adapter.protocol", err.Error()
	}
	if scanner, ok := obj["scanner"].(string); ok && scanner != p.ID {
		return lineFatal, "adapter.protocol", fmt.Sprintf("adapter record scanner is %q, not %q", scanner, p.ID)
	}
	if version, ok := obj["schema_version"]; ok && !jsonOne(version) {
		d.ErrorRule(diag.Path(path), "adapter.record", "adapter record schema_version is not 1")
		return lineRecord, "", ""
	}
	if err := validateRecord(kind, obj); err != nil {
		d.ErrorRule(diag.Path(path), "adapter.record", err.Error())
		return lineRecord, "", ""
	}
	if accept != nil && !accept[kind] {
		return lineRecord, "", ""
	}
	data, err := json.Marshal(obj)
	if err != nil {
		return lineFatal, "adapter.output", "can't write adapter record: " + err.Error()
	}
	if _, err := w.Write(append(data, '\n')); err != nil {
		return lineFatal, "adapter.output", "can't write adapter record: " + err.Error()
	}
	return lineRecord, "", ""
}

func adapterProblem(obj map[string]any, inputPath string) (diag.Problem, error) {
	rule, _ := obj["rule"].(string)
	level, _ := obj["level"].(string)
	message, _ := obj["message"].(string)
	if rule == "" {
		return diag.Problem{}, fmt.Errorf("adapter problem has no rule")
	}
	if level != "error" && level != "warning" {
		return diag.Problem{}, fmt.Errorf("adapter problem level %q is not error or warning", level)
	}
	if message == "" {
		return diag.Problem{}, fmt.Errorf("adapter problem has no message")
	}
	p := diag.Problem{Path: inputPath, Rule: rule, Level: level, Message: message}
	if path, ok := obj["path"].(string); ok && path != "" {
		p.Path = path
	}
	if value, ok := obj["line"]; ok {
		line, err := positiveInt(value)
		if err != nil {
			return diag.Problem{}, fmt.Errorf("adapter problem line: %w", err)
		}
		p.Line = &line
	}
	if value, ok := obj["column"]; ok {
		column, err := positiveInt(value)
		if err != nil {
			return diag.Problem{}, fmt.Errorf("adapter problem column: %w", err)
		}
		p.Column = &column
	}
	return p, nil
}

func problemLoc(problem diag.Problem) diag.Loc {
	path := problem.Path
	if path == "" {
		path = "."
	}
	loc := diag.Loc{Path: &path}
	if problem.Line != nil {
		line := *problem.Line
		loc.Line = &line
		if problem.Column != nil {
			column := *problem.Column
			loc.Column = &column
		}
	}
	return loc
}

func positiveInt(v any) (uint64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("not an integer")
	}
	i, err := n.Int64()
	if err != nil || i < 0 {
		return 0, fmt.Errorf("%s is not a positive integer", n)
	}
	return uint64(i), nil
}

func jsonOne(v any) bool {
	switch x := v.(type) {
	case json.Number:
		n, err := x.Int64()
		return err == nil && n == 1
	case float64:
		return x == 1
	case int:
		return x == 1
	}
	return false
}

// adapterKinds is the set of shared kinds a pack's capabilities allow, plus
// problem.
func (p *Pack) adapterKinds() map[string]bool {
	kinds := map[string]bool{"problem": true}
	if p.Capabilities.Stream {
		kinds["observation"] = true
	}
	if p.Capabilities.Assets {
		kinds["host"] = true
		kinds["component"] = true
		kinds["service"] = true
	}
	return kinds
}

var adapterMembers = map[string]map[string]bool{
	"observation": setOf(
		"kind", "schema_version", "scanner", "check_id", "title", "target", "severity",
		"cve", "cwe", "cvss", "product", "evidence", "observed_at",
	),
	"host": setOf(
		"kind", "schema_version", "hostname", "aliases", "ips", "macs", "type",
		"scanner", "observed_at",
	),
	"component": setOf(
		"kind", "schema_version", "type", "hostname", "ip", "manufacturer", "model",
		"virtual", "product", "version", "edition", "build", "cpe", "product_id",
		"release", "backported", "path", "port", "protocol", "package", "detected",
		"candidates", "confidence", "scanner", "observed_at",
	),
	"service": setOf(
		"kind", "schema_version", "hostname", "ip", "port", "protocol", "name",
		"product", "version", "scanner", "observed_at",
	),
	"problem": setOf(
		"kind", "schema_version", "path", "line", "column", "rule", "level",
		"message", "command", "suggestions", "end_column", "rev",
	),
}

var adapterNestedMembers = map[string]map[string]bool{
	"target":  setOf("host", "ip", "port", "protocol", "url"),
	"cvss":    setOf("score", "vector"),
	"product": setOf("name", "cpe", "version", "fixed_version"),
	"package": setOf("manager", "architecture"),
}

func checkAdapterMembers(kind string, obj map[string]any) error {
	allowed := adapterMembers[kind]
	for key, value := range obj {
		if strings.HasPrefix(key, "x-") {
			continue
		}
		if !allowed[key] {
			return fmt.Errorf("adapter %s record has unknown member %q", kind, key)
		}
		nested, ok := adapterNestedMembers[key]
		if !ok {
			continue
		}
		child, ok := value.(map[string]any)
		if !ok {
			continue
		}
		for childKey := range child {
			if strings.HasPrefix(childKey, "x-") {
				continue
			}
			if !nested[childKey] {
				return fmt.Errorf("adapter %s record has unknown member %q", kind, key+"."+childKey)
			}
		}
	}
	return nil
}

func adapterTempDir() (string, error) {
	dir, err := os.MkdirTemp("", "scanparse-adapter-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

func adapterEnv(dir string) []string {
	env := []string{"TZ=UTC", "HOME=" + dir, "TMPDIR=" + dir}
	for _, key := range []string{"PATH", "LANG", "LC_ALL"} {
		if value, ok := os.LookupEnv(key); ok && value != "" {
			env = append(env, key+"="+value)
		}
	}
	return env
}

func startAdapter(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd.Start()
}

func killAdapterGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}

func readAdapterLine(r *bufio.Reader, maxLine int64) (line []byte, n int64, tooLong bool, err error) {
	for {
		frag, fragErr := r.ReadSlice('\n')
		n += int64(len(frag))
		if int64(len(line))+int64(len(frag)) > maxLine+2 {
			return nil, n, true, nil
		}
		line = append(line, frag...)
		if errors.Is(fragErr, bufio.ErrBufferFull) {
			continue
		}
		return line, n, false, fragErr
	}
}

func readBounded(r io.Reader, max int64) ([]byte, bool) {
	var buf bytes.Buffer
	truncated := false
	chunk := make([]byte, 32<<10)
	for {
		n, err := r.Read(chunk)
		if n > 0 {
			remain := max - int64(buf.Len())
			switch {
			case remain <= 0:
				truncated = true
			case int64(n) > remain:
				buf.Write(chunk[:remain])
				truncated = true
			default:
				buf.Write(chunk[:n])
			}
		}
		if err != nil {
			break
		}
	}
	return buf.Bytes(), truncated
}

func forwardAdapterStderr(w io.Writer, id string, data []byte) {
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			continue
		}
		if len(line) > stderrLineMax {
			line = line[:stderrLineMax]
		}
		fmt.Fprintf(w, "scanparse: %s: %s\n", id, line)
	}
}

// adapter cache -------------------------------------------------------------

type adapterCache struct {
	SchemaVersion int                           `json:"schema_version"`
	Entries       map[string]AdapterDescription `json:"entries"`
}

func cacheKey(command, id string) (string, bool) {
	info, err := os.Stat(command)
	if err != nil {
		return "", false
	}
	key := fmt.Sprintf("%s\x00%d\x00%d\x00%s", command, info.Size(), info.ModTime().UnixNano(), id)
	return key, true
}

func readCachedDescription(command, id string) (AdapterDescription, bool) {
	key, ok := cacheKey(command, id)
	if !ok {
		return AdapterDescription{}, false
	}
	dir, err := StateDir()
	if err != nil {
		return AdapterDescription{}, false
	}
	data, err := os.ReadFile(dir + string(os.PathSeparator) + "adapter-cache.json")
	if err != nil {
		return AdapterDescription{}, false
	}
	var cache adapterCache
	if err := json.Unmarshal(data, &cache); err != nil || cache.SchemaVersion != 1 {
		return AdapterDescription{}, false
	}
	desc, ok := cache.Entries[key]
	return desc, ok
}

func writeCachedDescription(command, id string, desc AdapterDescription) {
	key, ok := cacheKey(command, id)
	if !ok {
		return
	}
	dir, err := StateDir()
	if err != nil {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	cache := adapterCache{SchemaVersion: 1, Entries: map[string]AdapterDescription{}}
	if data, err := os.ReadFile(dir + string(os.PathSeparator) + "adapter-cache.json"); err == nil {
		_ = json.Unmarshal(data, &cache)
		if cache.SchemaVersion != 1 || cache.Entries == nil {
			cache = adapterCache{SchemaVersion: 1, Entries: map[string]AdapterDescription{}}
		}
	}
	cache.Entries[key] = desc
	data, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".adapter-cache-")
	if err != nil {
		return
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(name)
		return
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return
	}
	_ = os.Rename(name, dir+string(os.PathSeparator)+"adapter-cache.json")
}

// sortedAdapterKinds is used by Pack.SharedKinds for adapter packs.
func (p *Pack) sortedAdapterKinds() []string {
	kinds := p.adapterKinds()
	delete(kinds, "problem")
	out := make([]string, 0, len(kinds))
	for _, kind := range []string{"observation", "host", "component", "service"} {
		if kinds[kind] {
			out = append(out, kind)
		}
	}
	return out
}
