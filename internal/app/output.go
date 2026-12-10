package app

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/astr4liteEx/chainkit/cli"
	ckrecord "github.com/astr4liteEx/chainkit/record"
	"github.com/astr4liteEx/chainkit/term"

	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/record"
)

// outputMode is what a command's stdout becomes: JSON Lines, terminal
// tables, or plain targets (D5, protocol P3.7).
type outputMode uint8

// stdoutIsTerminal decides tables versus records; tests swap it.
var stdoutIsTerminal = cli.IsTerminal

const (
	modeRecords outputMode = iota
	modeTables
	modePlain
)

// output is one command's stdout. Verbs write their records as JSON Lines
// through Writer; a terminal is drawn from those same lines (T1.2).
type output struct {
	mode  outputMode
	tw    *trackedWriter
	bw    *bufio.Writer
	sink  *lineSink
	table *term.Output
}

// newOutput chooses the command's stdout mode once. plain asks for targets
// only; otherwise a terminal without --json draws tables.
func newOutput(cmd *cobra.Command, plain bool, profile tableProfile) (*output, error) {
	mode := modeRecords
	switch {
	case plain && jsonFlag(cmd):
		return nil, cli.Usagef("--plain and --json cannot be combined")
	case plain:
		mode = modePlain
	case stdoutIsTerminal(cmd.OutOrStdout()) && !jsonFlag(cmd):
		mode = modeTables
	}
	o := &output{mode: mode}
	dst := cmd.OutOrStdout()
	if mode == modeRecords {
		o.bw = bufio.NewWriterSize(dst, 64<<10)
		o.tw = &trackedWriter{w: o.bw}
		return o, nil
	}
	o.sink = &lineSink{mode: mode, dst: dst, stderr: cmd.ErrOrStderr()}
	if mode == modeTables {
		style := term.DetectOS(dst)
		o.table = term.NewOutput(dst, nil, style, term.Options{
			Tables: true,
			Kinds:  profile.kinds(false),
			Tool:   "scanparse",
		})
		o.sink.table = o.table
	}
	o.bw = bufio.NewWriterSize(o.sink, 64<<10)
	o.tw = &trackedWriter{w: o.bw}
	return o, nil
}

// Writer is where a verb writes its records.
func (o *output) Writer() io.Writer { return o.tw }

// problems queues the command's own problem records after its good records
// (P3.2). In tables and plain modes they have already gone to stderr.
func (o *output) problems(d *diag.Diag) {
	if o.mode != modeRecords {
		return
	}
	for _, p := range d.Problems() {
		_, _ = o.tw.Write(record.AppendProblem(nil, p))
		_, _ = o.tw.Write([]byte{'\n'})
	}
}

// Finish flushes the buffers, draws any tables and turns a failed write or a
// reported problem into the command's exit.
func (o *output) Finish(d *diag.Diag) error {
	if err := o.bw.Flush(); err != nil {
		o.tw.err = true
	}
	if o.sink != nil {
		if err := o.sink.Flush(); err != nil {
			o.tw.err = true
		}
	}
	if o.table != nil {
		if err := o.table.Flush(); err != nil {
			o.tw.err = true
		}
	}
	if o.tw.failed() || d.Failed() {
		return cli.ErrProblems
	}
	return nil
}

// jsonFlag reports whether the root's --json was given.
func jsonFlag(cmd *cobra.Command) bool {
	json, err := cmd.Root().PersistentFlags().GetBool("json")
	return err == nil && json
}

// addPlainFlag registers the target-only output flag on a command whose
// records have one main target.
func addPlainFlag(cmd *cobra.Command, plain *bool) {
	cmd.Flags().BoolVar(plain, "plain", false,
		"Print one target per line: host or host:port; problems go to stderr")
}

// lineSink splits a command's JSON Lines and, for a terminal or --plain,
// turns them into tables or bare targets. Off those modes it is not used.
type lineSink struct {
	mode   outputMode
	dst    io.Writer
	stderr io.Writer
	table  *term.Output
	buf    []byte
	line   uint64
	closed bool
}

func (s *lineSink) Write(p []byte) (int, error) {
	if s.closed {
		return len(p), nil
	}
	s.buf = append(s.buf, p...)
	for {
		i := bytes.IndexByte(s.buf, '\n')
		if i < 0 {
			break
		}
		line := s.buf[:i]
		s.buf = s.buf[i+1:]
		if err := s.send(line); err != nil {
			if term.IsClosedPipe(err) {
				s.closed = true
				s.buf = nil
				return len(p), nil
			}
			return 0, err
		}
	}
	return len(p), nil
}

// Flush sends a last line the writer did not end with a newline.
func (s *lineSink) Flush() error {
	if s.closed || len(s.buf) == 0 {
		return nil
	}
	line := s.buf
	s.buf = nil
	err := s.send(line)
	if term.IsClosedPipe(err) {
		s.closed = true
		return nil
	}
	return err
}

func (s *lineSink) send(line []byte) error {
	if s.closed {
		return nil
	}
	s.line++
	if len(bytes.TrimSpace(line)) == 0 {
		return nil
	}
	var head struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(line, &head); err != nil {
		// The verbs write valid JSON; anything else is passed through as text.
		return nil
	}
	if head.Kind == "problem" {
		return s.problem(line)
	}
	switch s.mode {
	case modeTables:
		return s.table.WriteRecord(ckrecord.Rec{Kind: head.Kind, Raw: line, Line: int(s.line)})
	case modePlain:
		var obj map[string]any
		if err := json.Unmarshal(line, &obj); err != nil {
			return nil
		}
		target := plainTarget(obj)
		if target == "" {
			return nil
		}
		_, err := io.WriteString(s.dst, target+"\n")
		return err
	}
	return nil
}

// problem handles a problem record read from a stream. The command's own
// problems have already been written to stderr; an upstream one appears
// only there (P3.3, P3.7).
func (s *lineSink) problem(line []byte) error {
	var p ckrecord.Problem
	if err := json.Unmarshal(line, &p); err != nil {
		return nil
	}
	if p.Command == "scanparse" {
		return nil
	}
	_, err := io.WriteString(s.stderr, term.PlainProblem("scanparse", p))
	return err
}

// plainTarget is the one main target of a record (P3.7): host, host:port or
// scope's host.
func plainTarget(m map[string]any) string {
	switch stringAt(m, "kind") {
	case "observation":
		t := objectAt(m, "target")
		return hostPort(firstString(t, "host", "ip"), numberAt(t, "port"))
	case "nessus-result":
		h := objectAt(m, "host")
		return hostPort(firstString(h, "fqdn", "ip", "name"), numberAt(m, "port"))
	case "nessus-host":
		h := objectAt(m, "host")
		return firstString(h, "fqdn", "ip", "name")
	case "host":
		if h := stringAt(m, "hostname"); h != "" {
			return h
		}
		return firstStringIn(arrayAt(m, "ips"))
	case "service":
		return hostPort(firstString(m, "hostname", "ip"), numberAt(m, "port"))
	case "component":
		return firstString(m, "hostname", "ip")
	case "nessus-service":
		h := objectAt(m, "host")
		return hostPort(firstString(h, "fqdn", "ip", "name"), numberAt(m, "port"))
	case "scope":
		return stringAt(m, "host")
	}
	return ""
}

// hostPort joins a host and its port when there is one.
func hostPort(host string, port uint64) string {
	if host == "" {
		return ""
	}
	if port == 0 {
		return host
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func objectAt(m map[string]any, key string) map[string]any {
	v, _ := m[key].(map[string]any)
	return v
}

func stringAt(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func firstString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if s := stringAt(m, key); s != "" {
			return s
		}
	}
	return ""
}

func firstStringIn(v any) string {
	items, _ := v.([]any)
	for _, item := range items {
		if s, ok := item.(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func arrayAt(m map[string]any, key string) any { return m[key] }

func numberAt(m map[string]any, key string) uint64 {
	switch v := m[key].(type) {
	case float64:
		if v > 0 {
			return uint64(v)
		}
	case json.Number:
		n, err := v.Int64()
		if err == nil && n > 0 {
			return uint64(n)
		}
	}
	return 0
}
