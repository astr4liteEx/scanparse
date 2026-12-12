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
	"net"
	"strconv"
	"strings"

	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/input"
	"github.com/astr4liteEx/scanparse/internal/jsonobj"
	"github.com/astr4liteEx/scanparse/internal/nessus"
	"github.com/astr4liteEx/scanparse/internal/nmap"
	"github.com/astr4liteEx/scanparse/internal/record"
	"github.com/astr4liteEx/scanparse/internal/scanner"
	"github.com/astr4liteEx/scanparse/internal/shared"
)

// The two kinds the stream verbs understand. Every other kind passes
// through untouched.
const (
	KindResult      = "nessus-result"
	KindObservation = "observation"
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

// Result is a nessus-result or shared observation record, checked to have
// the members the verbs rely on. Kind says which shape Obj has.
type Result struct {
	Kind string
	Obj  *jsonobj.Object
	// Path is the input the record came from, used to give an observation
	// without a scan member one.
	Path string

	obs       *ckrecord.Observation
	obsErr    error
	converted bool
}

// Check validates a parsed nessus-result object. The error says what is
// wrong.
func Check(obj *jsonobj.Object) (*Result, error) {
	v, ok := obj.Get("schema_version")
	n, isUint := jsonobj.AsUint(v)
	if !ok || !isUint {
		return nil, errors.New("nessus-result has no schema_version")
	}
	if n != 1 {
		return nil, fmt.Errorf("nessus-result schema_version %d is newer than this scanparse knows (1)", n)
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
	return &Result{Kind: KindResult, Obj: obj}, nil
}

// CheckObservation validates a parsed observation object and decodes it into
// chainkit's shared type. The error says what is wrong.
func CheckObservation(obj *jsonobj.Object, raw []byte, line int) (*Result, error) {
	rec := ckrecord.Rec{Kind: KindObservation, Raw: raw, Line: line}
	var o ckrecord.Observation
	if err := rec.Decode(&o, 1); err != nil {
		return nil, err
	}
	if err := shared.Validate(&o); err != nil {
		return nil, err
	}
	o.Kind = KindObservation
	o.SchemaVersion = 1
	return &Result{Kind: KindObservation, Obj: obj, obs: &o}, nil
}

// Uint returns an unsigned member, zero when absent or not an integer.
func (r *Result) Uint(key string) uint64 {
	v, _ := r.Obj.Get(key)
	n, _ := jsonobj.AsUint(v)
	return n
}

// PluginID returns the Result's plugin_id. Observations carry it as the
// decimal check_id.
func (r *Result) PluginID() uint64 {
	if r.Kind == KindObservation {
		id, _ := strconv.ParseUint(r.CheckID(), 10, 64)
		return id
	}
	return r.Uint("plugin_id")
}

// Scanner returns the observation's scanner, or nessus for a lossless
// result.
func (r *Result) Scanner() string {
	if r.Kind == KindObservation {
		o, _ := r.Shared()
		if o != nil {
			return o.Scanner
		}
	}
	return shared.Nessus
}

// CheckID returns the scanner's stable check ID: plugin_id as a decimal for
// a lossless Nessus result.
func (r *Result) CheckID() string {
	if r.Kind == KindObservation {
		o, _ := r.Shared()
		if o != nil {
			return o.CheckID
		}
		return ""
	}
	return strconv.FormatUint(r.Uint("plugin_id"), 10)
}

// Severity returns the result's severity as Nessus's 0-4. A shared name is
// mapped back; an unknown name counts as info.
func (r *Result) Severity() uint8 {
	if r.Kind == KindObservation {
		o, _ := r.Shared()
		if o != nil {
			if rank, ok := shared.SeverityRank(o.Severity); ok {
				return rank
			}
		}
		return 0
	}
	return uint8(r.Uint("severity"))
}

// Port returns the target port, 0 for a host-level record.
func (r *Result) Port() uint16 {
	if r.Kind == KindObservation {
		o, _ := r.Shared()
		if o != nil {
			return uint16(o.Target.Port)
		}
		return 0
	}
	return uint16(r.Uint("port"))
}

// Protocol returns the target protocol.
func (r *Result) Protocol() string {
	if r.Kind == KindObservation {
		o, _ := r.Shared()
		if o != nil {
			return string(o.Target.Protocol)
		}
		return ""
	}
	return r.Str("protocol")
}

// Str returns a string member, or "" when absent. For observations the
// shared equivalents of the lossless members items reads are returned.
func (r *Result) Str(key string) string {
	if r.Kind == KindObservation {
		o, _ := r.Shared()
		if o != nil {
			switch key {
			case "plugin_name":
				return o.Title
			case "protocol":
				return string(o.Target.Protocol)
			}
		}
		return ""
	}
	v, _ := r.Obj.Get(key)
	s, _ := jsonobj.AsString(v)
	return s
}

// Host returns the Host identity: the lossless host member, or the target
// translated to the same shape.
func (r *Result) Host() jsonobj.Value {
	if r.Kind == KindObservation {
		o, _ := r.Shared()
		if o != nil {
			return shared.HostObject(o)
		}
		return jsonobj.Null{}
	}
	v, _ := r.Obj.Get("host")
	return v
}

// Scan returns the scan member. An observation may carry one as an extra;
// failing that, its input path names the stream.
func (r *Result) Scan() jsonobj.Value {
	if r.Kind == KindObservation {
		o, _ := r.Shared()
		if o != nil {
			if v := shared.ScanOf(o); v != (jsonobj.Null{}) {
				return v
			}
		}
		return jsonobj.Of(jsonobj.Member{Key: "file", Value: jsonobj.Str(r.Path)})
	}
	v, _ := r.Obj.Get("scan")
	return v
}

// Elements returns the lossless elements member. An observation has none.
func (r *Result) Elements() *jsonobj.Object {
	if r.Kind == KindObservation {
		return jsonobj.New()
	}
	v, _ := r.Obj.Get("elements")
	o, _ := jsonobj.AsObject(v)
	return o
}

// Output returns the record's output text: plugin_output, or evidence in an
// observation.
func (r *Result) Output() (string, bool) {
	if r.Kind == KindObservation {
		o, _ := r.Shared()
		if o != nil && o.Evidence != "" {
			return o.Evidence, true
		}
		return "", false
	}
	return jsonobj.AsString(mustGet(r.Obj, "plugin_output"))
}

// Shared returns the record as a shared observation. A lossless result is
// converted once and the result cached.
func (r *Result) Shared() (*ckrecord.Observation, error) {
	if r.Kind == KindObservation {
		return r.obs, r.obsErr
	}
	if !r.converted {
		r.converted = true
		r.obs, r.obsErr = shared.FromRaw(r.Obj)
	}
	return r.obs, r.obsErr
}

// Raw returns the record as a lossless nessus-result. An observation is
// converted, which loses members the shared kind does not carry.
func (r *Result) Raw() (*jsonobj.Object, error) {
	if r.Kind == KindResult {
		return r.Obj, nil
	}
	o, err := r.Shared()
	if err != nil {
		return nil, err
	}
	return shared.ToRaw(o, r.Path)
}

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

// Options says what to keep while reading. Raw asks for the scanner's own
// lossless kind; only Nessus has one.
type Options struct {
	Output      bool
	MinSeverity *uint8
	Raw         bool
}

// Read reads one input already sniffed as format, calling on for each event;
// on returns false to stop. It returns false when the input was broken off.
func Read(name string, src *bufio.Reader, format input.Format, opts Options, d *diag.Diag, on func(Event) bool) bool {
	switch format.Kind {
	case input.XML:
		s, ok := scanner.Lookup(format.Scanner)
		if !ok {
			d.Error(diag.Path(name), fmt.Sprintf("unknown XML root %q: no built-in or enabled scanner matched; run scanparse scanners list or use --scanner <id>", format.Root))
			return false
		}
		desc := s.Descriptor()
		if !desc.Stream {
			d.Error(diag.Path(name), string(desc.Name)+" scans are not read by this command")
			return false
		}
		if desc.Name == scanner.Nmap {
			if opts.Raw {
				d.Error(diag.Path(name), "nmap scans have no lossless record kind; --raw is for Nessus scans")
				return false
			}
			return readNmap(name, src, opts, d, on)
		}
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
	if !v.on(Event{Kind: ResultEvent, Result: &Result{Kind: KindResult, Obj: obj, Path: v.file}}) {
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

// readNmap reads an nmap XML scan into the same events as a Nessus scan:
// a Host before its scripts, then one ResultEvent per NSE script. nmap has
// no lossless record, so raw was refused above.
func readNmap(name string, src *bufio.Reader, opts Options, d *diag.Diag, on func(Event) bool) bool {
	return nmap.Parse(src, name, d, func(h *nmap.Host) bool {
		if !on(Event{Kind: HostEvent, Host: nmapHostValue(h)}) {
			return false
		}
		for _, o := range h.Observations(name, opts.Output) {
			res := ObservationResult(o, name)
			if opts.MinSeverity != nil && res.Severity() < *opts.MinSeverity {
				continue
			}
			if !on(Event{Kind: ResultEvent, Result: res}) {
				return false
			}
		}
		return true
	})
}

// ObservationResult makes a stream Result from a scanner-neutral observation
// that did not come from a JSON line. Its raw member is against the lossless
// rules, so raw readers must refuse the input first.
func ObservationResult(o *ckrecord.Observation, path string) *Result {
	o.Kind = KindObservation
	o.SchemaVersion = 1
	return &Result{Kind: KindObservation, obs: o, Path: path}
}

// nmapHostValue is the Host identity a nmap observation targets, in the
// lossless host shape matching uses.
func nmapHostValue(h *nmap.Host) *jsonobj.Object {
	name := h.BestName()
	o := jsonobj.Of(jsonobj.Member{Key: "name", Value: jsonobj.Str(name)})
	if ip := h.PrimaryIP(); ip != "" {
		o.Set("ip", jsonobj.Str(ip))
	}
	if name != "" && net.ParseIP(name) == nil && strings.Contains(name, ".") {
		o.Set("fqdn", jsonobj.Str(name))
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
		kind, _ := jsonobj.AsString(mustGet(line.Obj, "kind"))
		var res *Result
		switch kind {
		case KindResult:
			var err error
			res, err = Check(line.Obj)
			if err != nil {
				d.Error(diag.Line(name, line.Number), "dropping a record: "+err.Error())
				continue
			}
			if !opts.Output {
				res.Obj.Delete("plugin_output")
			}
		case KindObservation:
			var err error
			res, err = CheckObservation(line.Obj, line.Raw, int(line.Number))
			if err != nil {
				d.Error(diag.Line(name, line.Number), "dropping a record: "+err.Error())
				continue
			}
			if !opts.Output {
				if o, _ := res.Shared(); o != nil {
					o.Evidence = ""
				}
			}
		default:
			if !on(Event{Kind: PassEvent, Raw: line.Raw}) {
				return true
			}
			continue
		}
		res.Path = name
		if opts.MinSeverity != nil && res.Severity() < *opts.MinSeverity {
			continue
		}
		if !on(Event{Kind: ResultEvent, Result: res}) {
			return true
		}
	}
}
