// Package nessus reads .nessus (NessusClientData_v2) scans as a stream.
//
// Parse walks one scan and calls a Visitor for the policy, the report, each
// Host and each Result. It holds one ReportItem at a time plus its Host's
// properties, so memory stays flat however large the scan is. It follows the
// Rust implementation that step 5.1 compares against: same records, messages
// and exit behaviour.
package nessus

import (
	"strconv"
	"strings"
)

// Options says what Parse reads and keeps.
type Options struct {
	// Output keeps each Result's plugin_output.
	Output bool
	// MinSeverity drops Results below this severity while parsing.
	MinSeverity *uint8
	// ReadPolicy reads the Policy's name and ServerPreferences.
	ReadPolicy bool
}

func (o Options) below(severity uint8) bool {
	return o.MinSeverity != nil && severity < *o.MinSeverity
}

// Policy is the parts of the Policy scanparse reads.
type Policy struct {
	Name              *string
	ServerPreferences []Property
}

// Property is a name and value in file order.
type Property struct {
	Name  string
	Value string
}

// Host is one ReportHost: its name and every HostProperties tag, in file order.
type Host struct {
	Name       string
	Properties []Property
}

// Property returns the first property called name.
func (h *Host) Property(name string) *string {
	for i := range h.Properties {
		if h.Properties[i].Name == name {
			return &h.Properties[i].Value
		}
	}
	return nil
}

// IP is host-ip, when the first such tag is not empty.
func (h *Host) IP() *string { return nonEmpty(h.Property("host-ip")) }

// FQDN is host-fqdn, when the first such tag is not empty.
func (h *Host) FQDN() *string { return nonEmpty(h.Property("host-fqdn")) }

func nonEmpty(s *string) *string {
	if s == nil || *s == "" {
		return nil
	}
	return s
}

// Element is a ReportItem child element and its values.
type Element struct {
	Name   string
	Values []string
}

// ReportItem is one Result.
type ReportItem struct {
	Port         uint16
	Protocol     string
	SvcName      string
	Severity     uint8
	PluginID     uint64
	PluginName   string
	PluginFamily string
	// Elements holds every child element but plugin_output, by verbatim name,
	// in first-seen order: values trimmed, repeats appended, and newline-joined
	// cpe and see_also split.
	Elements []Element
	// PluginOutput is verbatim and only present when Options.Output was set.
	PluginOutput *string
}

// SEVERITYNAMES are Nessus's severities by number, as people say them.
var SEVERITYNAMES = [5]string{"info", "low", "medium", "high", "critical"}

// SeverityName names a severity; numbers above 4 count as critical.
func SeverityName(sev uint8) string {
	if sev > 4 {
		sev = 4
	}
	return SEVERITYNAMES[sev]
}

// ParseSeverity reads a severity given as 0-4 or as its name, any case.
func ParseSeverity(s string) (uint8, bool) {
	s = strings.TrimSpace(s)
	if n, err := strconv.ParseUint(s, 10, 8); err == nil && n <= 4 {
		return uint8(n), true
	}
	for i, name := range SEVERITYNAMES {
		if strings.EqualFold(name, s) {
			return uint8(i), true
		}
	}
	return 0, false
}

// Visitor is called as Parse walks a scan. Embed Noop for the empty methods.
type Visitor interface {
	// Policy is called when Options.ReadPolicy is set.
	Policy(p Policy)
	// Report is called for the Report element; name is nil without a name
	// attribute.
	Report(name *string)
	// Host is called once its properties are read and before its Results.
	Host(h *Host)
	// Item is called for a Result on the current Host.
	Item(h *Host, it ReportItem)
	// Below is called for a Result skipped by MinSeverity.
	Below(h *Host, severity uint8)
	// HostEnd is called at the end of a Host.
	HostEnd(h *Host)
	// Stop is checked after each Result; true stops reading (stdout closed).
	Stop() bool
}

// Noop supplies empty Visitor methods.
type Noop struct{}

func (Noop) Policy(Policy)          {}
func (Noop) Report(*string)         {}
func (Noop) Host(*Host)             {}
func (Noop) Item(*Host, ReportItem) {}
func (Noop) Below(*Host, uint8)     {}
func (Noop) HostEnd(*Host)          {}
func (Noop) Stop() bool             { return false }
