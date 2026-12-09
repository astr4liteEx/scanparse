// Package stream reads Results from either a .nessus scan or a
// nessus-result stream, for the verbs that take both (items, merge, diff).
// Either way each Result arrives as a validated nessus-result object, and
// records of other kinds arrive as their raw bytes, to pass through.
package stream

import (
	"bufio"
	"errors"
	"fmt"
	"io"

	"github.com/astr4liteEx/nessie/internal/diag"
	"github.com/astr4liteEx/nessie/internal/input"
	"github.com/astr4liteEx/nessie/internal/jsonobj"
	"github.com/astr4liteEx/nessie/internal/nessus"
	"github.com/astr4liteEx/nessie/internal/record"
)

// MaxLine is the longest line read or written: 16 MiB.
const MaxLine = 16 << 20

// Line is one non-blank line of a JSON Lines stream. A malformed line has a
// Reason and no Obj.
type Line struct {
	Number uint64
	Raw    []byte
	Obj    *jsonobj.Object
	Reason string
}

// Reader reads JSON Lines with their line numbers and raw bytes.
type Reader struct {
	br   *bufio.Reader
	line uint64
	max  int
}

// NewReader reads from br, capping a line at MaxLine.
func NewReader(br *bufio.Reader) *Reader { return &Reader{br: br, max: MaxLine} }

// NewReaderMax is NewReader with a different line cap, for tests.
func NewReaderMax(br *bufio.Reader, max int) *Reader { return &Reader{br: br, max: max} }

// Next returns the next non-blank line, or io.EOF at the end of the stream.
func (r *Reader) Next() (*Line, error) {
	for {
		buf, got, tooLong, err := r.readLine()
		if err != nil {
			return nil, err
		}
		if !got {
			return nil, io.EOF
		}
		r.line++
		if tooLong {
			return &Line{Number: r.line, Reason: fmt.Sprintf("line longer than %d MiB", r.max/(1024*1024))}, nil
		}
		if len(buf) > 0 && buf[len(buf)-1] == '\r' {
			buf = buf[:len(buf)-1]
		}
		if allSpace(buf) {
			continue
		}
		obj, err := jsonobj.ParseObject(buf)
		if err != nil {
			reason := "invalid JSON: " + err.Error()
			if err.Error() == "not a JSON object" {
				reason = "not a JSON object"
			}
			return &Line{Number: r.line, Raw: buf, Reason: reason}, nil
		}
		return &Line{Number: r.line, Raw: buf, Obj: obj}, nil
	}
}

// readLine reads one line without its newline, keeping at most max bytes and
// discarding the rest of a longer line. It reports whether any byte was read
// and whether the line was over the cap.
func (r *Reader) readLine() ([]byte, bool, bool, error) {
	var buf []byte
	got, tooLong := false, false
	for {
		chunk, err := r.br.ReadSlice('\n')
		if len(chunk) > 0 {
			got = true
		}
		done := false
		switch {
		case err == nil:
			done = true
		case errors.Is(err, bufio.ErrBufferFull):
		case errors.Is(err, io.EOF):
			if !got {
				return buf, false, tooLong, nil
			}
			if !tooLong {
				if len(buf)+len(chunk) > r.max {
					tooLong = true
					buf = nil
				} else {
					buf = append(buf, chunk...)
				}
			}
			return buf, true, tooLong, nil
		default:
			return nil, false, false, err
		}
		n := len(chunk)
		if done {
			n-- // the newline
		}
		if !tooLong {
			if len(buf)+n > r.max {
				tooLong = true
				buf = nil
			} else {
				buf = append(buf, chunk[:n]...)
			}
		}
		if done {
			return buf, true, tooLong, nil
		}
	}
}

func allSpace(b []byte) bool {
	for _, c := range b {
		switch c {
		case ' ', '\t', '\r', '\n', '\f', '\v':
		default:
			return false
		}
	}
	return true
}

// Result is a nessus-result record, checked to have the members nessie
// relies on.
type Result struct {
	Obj *jsonobj.Object
}

// Check validates a parsed object. The error says what is wrong.
func Check(obj *jsonobj.Object) (*Result, error) {
	v, ok := obj.Get("schema_version")
	n, isUint := jsonobj.AsUint(v)
	if !ok || !isUint {
		return nil, errors.New("nessus-result has no schema_version")
	}
	if n != 1 {
		return nil, fmt.Errorf("nessus-result schema_version %d is newer than this nessie knows (1)", n)
	}
	int := func(k string, max uint64) bool {
		v, ok := obj.Get(k)
		if !ok {
			return false
		}
		n, ok := jsonobj.AsUint(v)
		return ok && n <= max
	}
	str := func(k string) bool {
		v, ok := obj.Get(k)
		if !ok {
			return false
		}
		_, ok = jsonobj.AsString(v)
		return ok
	}
	object := func(k string) bool {
		v, ok := obj.Get(k)
		if !ok {
			return false
		}
		_, ok = jsonobj.AsObject(v)
		return ok
	}
	for _, f := range []struct {
		key string
		ok  bool
	}{
		{"plugin_id", int("plugin_id", ^uint64(0))},
		{"port", int("port", 65535)},
		{"severity", int("severity", 4)},
		{"protocol", str("protocol")},
		{"svc_name", str("svc_name")},
		{"plugin_name", str("plugin_name")},
		{"plugin_family", str("plugin_family")},
		{"host", object("host")},
		{"scan", object("scan")},
		{"elements", object("elements")},
	} {
		if !f.ok {
			return nil, fmt.Errorf("nessus-result has no valid %s", f.key)
		}
	}
	return &Result{Obj: obj}, nil
}

// Uint returns an unsigned member, zero when absent or not an integer.
func (r *Result) Uint(key string) uint64 {
	v, _ := r.Obj.Get(key)
	n, _ := jsonobj.AsUint(v)
	return n
}

// PluginID returns the Result's plugin_id.
func (r *Result) PluginID() uint64 { return r.Uint("plugin_id") }

// Severity returns the Result's severity.
func (r *Result) Severity() uint8 { return uint8(r.Uint("severity")) }

// Port returns the Result's port.
func (r *Result) Port() uint16 { return uint16(r.Uint("port")) }

// Str returns a string member, or "" when absent.
func (r *Result) Str(key string) string {
	v, _ := r.Obj.Get(key)
	s, _ := jsonobj.AsString(v)
	return s
}

// Host returns the host member.
func (r *Result) Host() jsonobj.Value {
	v, _ := r.Obj.Get("host")
	return v
}

// Scan returns the scan member.
func (r *Result) Scan() jsonobj.Value {
	v, _ := r.Obj.Get("scan")
	return v
}

// Elements returns the elements member.
func (r *Result) Elements() *jsonobj.Object {
	v, _ := r.Obj.Get("elements")
	o, _ := jsonobj.AsObject(v)
	return o
}

// Output returns plugin_output when the record has it.
func (r *Result) Output() (string, bool) { return jsonobj.AsString(mustGet(r.Obj, "plugin_output")) }

func mustGet(o *jsonobj.Object, key string) jsonobj.Value {
	v, _ := o.Get(key)
	return v
}

// EventKind is what reading an input yields.
type EventKind int

const (
	// HostEvent is a ReportHost in an XML input, before its Results. diff
	// uses it to tell a Host that was scanned from one that wasn't.
	HostEvent EventKind = iota
	// ResultEvent is a validated nessus-result.
	ResultEvent
	// PassEvent is a line of another kind, exactly as read.
	PassEvent
)

// Event is one thing read from an input.
type Event struct {
	Kind   EventKind
	Host   *jsonobj.Object
	Result *Result
	Raw    []byte
}

// Options says what to keep while reading.
type Options struct {
	Output      bool
	MinSeverity *uint8
}

// Read reads one input already sniffed as format, calling on for each event;
// on returns false to stop. It returns false when the input was broken off.
func Read(name string, src *bufio.Reader, format input.Format, opts Options, d *diag.Diag, on func(Event) bool) bool {
	switch format.Kind {
	case input.XML:
		v := &xmlVisitor{file: name, host: jsonobj.Null{}, on: on}
		return nessus.Parse(src, name, nessus.Options{Output: opts.Output, MinSeverity: opts.MinSeverity}, v, d)
	case input.JSONL:
		return readJSONL(name, src, opts, d, on)
	case input.Empty:
		return true
	default:
		d.Error(diag.Path(name), "neither a .nessus scan nor JSON Lines")
		return false
	}
}

type xmlVisitor struct {
	nessus.Noop
	file     string
	scan     *jsonobj.Object
	host     jsonobj.Value
	on       func(Event) bool
	stopped  bool
	haveScan bool
}

func (v *xmlVisitor) Report(name *string) {
	v.scan = jsonobj.Of(jsonobj.Member{Key: "file", Value: jsonobj.Str(v.file)})
	if name != nil {
		v.scan.Set("name", jsonobj.Str(*name))
	}
	v.haveScan = true
}

func (v *xmlVisitor) Host(h *nessus.Host) {
	v.host = hostValue(h)
	if !v.on(Event{Kind: HostEvent, Host: v.host.(*jsonobj.Object)}) {
		v.stopped = true
	}
}

func (v *xmlVisitor) Item(h *nessus.Host, it nessus.ReportItem) {
	scan := v.scan
	if !v.haveScan {
		scan = jsonobj.Of(jsonobj.Member{Key: "file", Value: jsonobj.Str(v.file)})
	}
	scanRec := record.Scan{File: v.file}
	if n, ok := scan.Get("name"); ok {
		s, _ := jsonobj.AsString(n)
		scanRec.Name = &s
	}
	line := record.AppendResult(nil, scanRec, record.HostOf(h), it)
	obj, err := jsonobj.ParseObject(line)
	if err != nil {
		// The record builder cannot produce invalid JSON.
		panic("stream: result builder: " + err.Error())
	}
	if !v.on(Event{Kind: ResultEvent, Result: &Result{Obj: obj}}) {
		v.stopped = true
	}
}

func (v *xmlVisitor) Stop() bool { return v.stopped }

func hostValue(h *nessus.Host) *jsonobj.Object {
	o := jsonobj.Of(jsonobj.Member{Key: "name", Value: jsonobj.Str(h.Name)})
	if ip := h.IP(); ip != nil {
		o.Set("ip", jsonobj.Str(*ip))
	}
	if fqdn := h.FQDN(); fqdn != nil {
		o.Set("fqdn", jsonobj.Str(*fqdn))
	}
	return o
}

func readJSONL(name string, src *bufio.Reader, opts Options, d *diag.Diag, on func(Event) bool) bool {
	r := NewReader(src)
	for {
		line, err := r.Next()
		if err == io.EOF {
			return true
		}
		if err != nil {
			d.Error(diag.Path(name), "can't read: "+err.Error())
			return false
		}
		if line.Reason != "" {
			d.Error(diag.Line(name, line.Number), line.Reason)
			continue
		}
		if kind, _ := jsonobj.AsString(mustGet(line.Obj, "kind")); kind != "nessus-result" {
			if !on(Event{Kind: PassEvent, Raw: line.Raw}) {
				return true
			}
			continue
		}
		res, err := Check(line.Obj)
		if err != nil {
			d.Error(diag.Line(name, line.Number), "dropping a record: "+err.Error())
			continue
		}
		if opts.MinSeverity != nil && res.Severity() < *opts.MinSeverity {
			continue
		}
		if !opts.Output {
			res.Obj.Delete("plugin_output")
		}
		if !on(Event{Kind: ResultEvent, Result: res}) {
			return true
		}
	}
}
