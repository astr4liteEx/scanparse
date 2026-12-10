// Package verbs holds the source verbs that read scans: the original code's
// results, hosts and scan visitors, without the command-line layer. The app
// package puts them on chainkit's commands.
package verbs

import (
	"bufio"
	"io"
	"strings"

	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/nessus"
	"github.com/astr4liteEx/scanparse/internal/record"
	"github.com/astr4liteEx/scanparse/internal/shared"
)

const outputBuffer = 64 << 10

// Results writes one observation per ReportItem, or one lossless
// nessus-result with raw. It returns false when the scan was refused or
// broken off; diagnostic text and problem records are the caller's to write.
func Results(w io.Writer, path string, src io.Reader, opts nessus.Options, d *diag.Diag, raw bool) bool {
	bw := bufio.NewWriterSize(w, outputBuffer)
	out := &resultsOut{w: bw, file: path, raw: raw}
	ok := nessus.Parse(src, path, opts, out, d)
	_ = bw.Flush()
	return ok
}

type resultsOut struct {
	nessus.Noop
	w      *bufio.Writer
	file   string
	raw    bool
	scan   record.Scan
	host   record.Host
	buf    []byte
	closed bool
}

func (o *resultsOut) Report(name *string) {
	o.scan = record.Scan{File: o.file, Name: name}
}

func (o *resultsOut) Host(h *nessus.Host) {
	o.host = record.HostOf(h)
}

func (o *resultsOut) Item(_ *nessus.Host, it nessus.ReportItem) {
	if o.closed {
		return
	}
	if o.raw {
		o.buf = record.AppendResult(o.buf[:0], o.scan, o.host, it)
		o.buf = append(o.buf, '\n')
		if _, err := o.w.Write(o.buf); err != nil {
			o.closed = true
		}
		return
	}
	obs := shared.FromResult(record.ScanValue(o.scan), record.HostValue(o.host), it, itemOutput(it))
	if err := ckrecord.Emit(o.w, obs); err != nil {
		o.closed = true
	}
}

// itemOutput reports whether the parser kept plugin_output for this Result.
func itemOutput(it nessus.ReportItem) bool { return it.PluginOutput != nil }

func (o *resultsOut) Stop() bool { return o.closed }

// Hosts writes one nessus-host per ReportHost, with every HostProperties tag
// and its Result counts. Results are only counted, never kept.
func Hosts(w io.Writer, path string, src io.Reader, d *diag.Diag) bool {
	bw := bufio.NewWriterSize(w, outputBuffer)
	maxSeverity := uint8(255)
	out := &hostsOut{w: bw, file: path}
	ok := nessus.Parse(src, path, nessus.Options{MinSeverity: &maxSeverity}, out, d)
	_ = bw.Flush()
	return ok
}

type hostsOut struct {
	nessus.Noop
	w          *bufio.Writer
	file       string
	scan       record.Scan
	counts     record.Counts
	buf        []byte
	closed     bool
	haveReport bool
}

func (o *hostsOut) Report(name *string) {
	o.scan = record.Scan{File: o.file, Name: name}
	o.haveReport = true
}

func (o *hostsOut) Host(*nessus.Host) {
	o.counts = record.Counts{}
}

func (o *hostsOut) Item(_ *nessus.Host, it nessus.ReportItem) {
	o.counts.Add(it.Severity)
}

func (o *hostsOut) Below(_ *nessus.Host, severity uint8) {
	o.counts.Add(severity)
}

func (o *hostsOut) HostEnd(h *nessus.Host) {
	if o.closed {
		return
	}
	o.buf = record.AppendHost(o.buf[:0], o.scan, h, o.counts)
	o.buf = append(o.buf, '\n')
	if _, err := o.w.Write(o.buf); err != nil {
		o.closed = true
	}
}

func (o *hostsOut) Stop() bool { return o.closed }

// Scan writes one nessus-scan per file: names, server preferences, counts and
// the scanner version from Nessus plugin 19506.
func Scan(w io.Writer, path string, src io.Reader, d *diag.Diag) bool {
	bw := bufio.NewWriterSize(w, outputBuffer)
	out := &scanOut{w: bw, file: path}
	ok := nessus.Parse(src, path, nessus.Options{Output: true, ReadPolicy: true}, out, d)
	if ok {
		out.write()
	}
	_ = bw.Flush()
	return ok
}

// scanInfo is the Nessus Scan Information plugin: the only place the scanner
// version is written.
const scanInfo uint64 = 19506

type scanOut struct {
	nessus.Noop
	w             *bufio.Writer
	file          string
	report        *string
	policy        nessus.Policy
	hosts         uint64
	counts        record.Counts
	nessusVersion *string
	feedVersion   *string
	sawScanInfo   bool
}

func (o *scanOut) Policy(p nessus.Policy) { o.policy = p }

func (o *scanOut) Report(name *string) { o.report = name }

func (o *scanOut) Host(*nessus.Host) { o.hosts++ }

func (o *scanOut) Item(_ *nessus.Host, it nessus.ReportItem) {
	o.counts.Add(it.Severity)
	if it.PluginID == scanInfo && !o.sawScanInfo {
		o.sawScanInfo = true
		out := ""
		if it.PluginOutput != nil {
			out = *it.PluginOutput
		}
		o.nessusVersion = infoValue(out, "nessus version")
		o.feedVersion = infoValue(out, "plugin feed version")
	}
}

func (o *scanOut) write() {
	o.w.Write(record.AppendScan(nil, o.file, o.report, o.policy.Name, o.policy.ServerPreferences, o.hosts, o.counts, o.nessusVersion, o.feedVersion))
	o.w.WriteByte('\n')
}

// infoValue is the value of a `Key : value` line in 19506's output. Keys are
// matched without case; a trailing note in parentheses is dropped.
func infoValue(out, key string) *string {
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), key) {
			continue
		}
		v = strings.TrimSpace(v)
		if head, _, ok := strings.Cut(v, " ("); ok {
			v = head
		}
		v = strings.TrimSpace(v)
		if v == "" {
			return nil
		}
		return &v
	}
	return nil
}
