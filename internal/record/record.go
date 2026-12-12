// Package record builds scanparse's records, in the member order the Rust
// version (and the schemas in schema/) use.
package record

import (
	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/jsonl"
	"github.com/astr4liteEx/scanparse/internal/jsonobj"
	"github.com/astr4liteEx/scanparse/internal/nessus"
)

// Scan is the scan member: which file a record came from.
type Scan struct {
	File string
	Name *string
}

// Host is the host member: the Host's identity as the scan gives it.
type Host struct {
	Name string
	IP   *string
	FQDN *string
}

// HostOf derives the host member from a parsed Host.
func HostOf(h *nessus.Host) Host {
	return Host{Name: h.Name, IP: h.IP(), FQDN: h.FQDN()}
}

// Counts are Result counts by severity.
type Counts [5]uint64

// Add counts one Result; severities above 4 count as critical.
func (c *Counts) Add(severity uint8) {
	if severity > 4 {
		severity = 4
	}
	c[severity]++
}

// Total counts every Result.
func (c Counts) Total() uint64 {
	var n uint64
	for _, v := range c {
		n += v
	}
	return n
}

// ScanValue is the scan member as an ordered value, for shared records.
func ScanValue(scan Scan) *jsonobj.Object {
	o := jsonobj.Of(jsonobj.Member{Key: "file", Value: jsonobj.Str(scan.File)})
	if scan.Name != nil {
		o.Set("name", jsonobj.Str(*scan.Name))
	}
	return o
}

// HostValue is the host member as an ordered value, for shared records.
func HostValue(host Host) *jsonobj.Object {
	o := jsonobj.Of(jsonobj.Member{Key: "name", Value: jsonobj.Str(host.Name)})
	if host.IP != nil {
		o.Set("ip", jsonobj.Str(*host.IP))
	}
	if host.FQDN != nil {
		o.Set("fqdn", jsonobj.Str(*host.FQDN))
	}
	return o
}

func appendScan(dst []byte, scan Scan) []byte {
	dst = append(dst, '{')
	dst = jsonl.AppendKey(dst, "file")
	dst = jsonl.AppendString(dst, scan.File)
	if scan.Name != nil {
		dst = append(dst, ',')
		dst = jsonl.AppendKey(dst, "name")
		dst = jsonl.AppendString(dst, *scan.Name)
	}
	return append(dst, '}')
}

func appendHost(dst []byte, host Host) []byte {
	dst = append(dst, '{')
	dst = jsonl.AppendKey(dst, "name")
	dst = jsonl.AppendString(dst, host.Name)
	if host.IP != nil {
		dst = append(dst, ',')
		dst = jsonl.AppendKey(dst, "ip")
		dst = jsonl.AppendString(dst, *host.IP)
	}
	if host.FQDN != nil {
		dst = append(dst, ',')
		dst = jsonl.AppendKey(dst, "fqdn")
		dst = jsonl.AppendString(dst, *host.FQDN)
	}
	return append(dst, '}')
}

func appendCounts(dst []byte, counts Counts) []byte {
	dst = append(dst, '{')
	dst = jsonl.AppendKey(dst, "total")
	dst = jsonl.AppendUint(dst, counts.Total())
	for severity, n := range counts {
		dst = append(dst, ',')
		dst = jsonl.AppendKey(dst, severityKey(severity))
		dst = jsonl.AppendUint(dst, n)
	}
	return append(dst, '}')
}

func severityKey(severity int) string {
	return string(rune('0' + severity))
}

// AppendResult appends one nessus-result line without its newline.
func AppendResult(dst []byte, scan Scan, host Host, it nessus.ReportItem) []byte {
	dst = append(dst, `{"kind":"nessus-result","schema_version":1,"scan":`...)
	dst = appendScan(dst, scan)
	dst = append(dst, `,"host":`...)
	dst = appendHost(dst, host)
	dst = append(dst, `,"port":`...)
	dst = jsonl.AppendUint(dst, uint64(it.Port))
	dst = append(dst, `,"protocol":`...)
	dst = jsonl.AppendString(dst, it.Protocol)
	dst = append(dst, `,"svc_name":`...)
	dst = jsonl.AppendString(dst, it.SvcName)
	dst = append(dst, `,"severity":`...)
	dst = jsonl.AppendUint(dst, uint64(it.Severity))
	dst = append(dst, `,"plugin_id":`...)
	dst = jsonl.AppendUint(dst, it.PluginID)
	dst = append(dst, `,"plugin_name":`...)
	dst = jsonl.AppendString(dst, it.PluginName)
	dst = append(dst, `,"plugin_family":`...)
	dst = jsonl.AppendString(dst, it.PluginFamily)
	dst = append(dst, `,"elements":`...)
	dst = appendElements(dst, it.Elements)
	if it.PluginOutput != nil {
		dst = append(dst, `,"plugin_output":`...)
		dst = jsonl.AppendString(dst, *it.PluginOutput)
	}
	return append(dst, '}')
}

func appendElements(dst []byte, elements []nessus.Element) []byte {
	dst = append(dst, '{')
	for i, element := range elements {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = jsonl.AppendKey(dst, element.Name)
		dst = append(dst, '[')
		for j, value := range element.Values {
			if j > 0 {
				dst = append(dst, ',')
			}
			dst = jsonl.AppendString(dst, value)
		}
		dst = append(dst, ']')
	}
	return append(dst, '}')
}

// AppendHost appends one nessus-host line without its newline.
func AppendHost(dst []byte, scan Scan, h *nessus.Host, counts Counts) []byte {
	dst = append(dst, `{"kind":"nessus-host","schema_version":1,"scan":`...)
	dst = appendScan(dst, scan)
	dst = append(dst, `,"host":`...)
	dst = appendHost(dst, HostOf(h))
	dst = append(dst, `,"properties":`...)
	dst = appendProperties(dst, h.Properties)
	dst = append(dst, `,"results":`...)
	dst = appendCounts(dst, counts)
	return append(dst, '}')
}

// AppendScan appends one nessus-scan line without its newline.
func AppendScan(dst []byte, file string, reportName, policyName *string, prefs []nessus.Property, hosts uint64, counts Counts, nessusVersion, feedVersion *string) []byte {
	scan := Scan{File: file, Name: reportName}
	dst = append(dst, `{"kind":"nessus-scan","schema_version":1,"scan":`...)
	dst = appendScan(dst, scan)
	if reportName != nil {
		dst = append(dst, `,"name":`...)
		dst = jsonl.AppendString(dst, *reportName)
	}
	if policyName != nil {
		dst = append(dst, `,"policy_name":`...)
		dst = jsonl.AppendString(dst, *policyName)
	}
	dst = append(dst, `,"server_preferences":`...)
	dst = appendProperties(dst, prefs)
	dst = append(dst, `,"hosts":`...)
	dst = jsonl.AppendUint(dst, hosts)
	dst = append(dst, `,"results":`...)
	dst = appendCounts(dst, counts)
	if nessusVersion != nil {
		dst = append(dst, `,"nessus_version":`...)
		dst = jsonl.AppendString(dst, *nessusVersion)
	}
	if feedVersion != nil {
		dst = append(dst, `,"feed_version":`...)
		dst = jsonl.AppendString(dst, *feedVersion)
	}
	return append(dst, '}')
}

// appendProperties writes an object from properties in first-seen order; a
// repeated name keeps its first position and takes the later value, as
// serde_json's preserve_order map does.
func appendProperties(dst []byte, props []nessus.Property) []byte {
	keys := make([]string, 0, len(props))
	values := make([]string, 0, len(props))
	index := make(map[string]int, len(props))
	for _, p := range props {
		if i, ok := index[p.Name]; ok {
			values[i] = p.Value
			continue
		}
		index[p.Name] = len(keys)
		keys = append(keys, p.Name)
		values = append(values, p.Value)
	}
	dst = append(dst, '{')
	for i, key := range keys {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = jsonl.AppendKey(dst, key)
		dst = jsonl.AppendString(dst, values[i])
	}
	return append(dst, '}')
}

// AppendProblem appends one problem record line without its newline.
func AppendProblem(dst []byte, p diag.Problem) []byte {
	dst = append(dst, `{"kind":"problem","path":`...)
	dst = jsonl.AppendString(dst, p.Path)
	level := p.Level
	if level == "" {
		level = "error"
	}
	rule := p.Rule
	if rule == "" {
		rule = "input"
	}
	dst = append(dst, `,"rule":`...)
	dst = jsonl.AppendString(dst, rule)
	dst = append(dst, `,"level":`...)
	dst = jsonl.AppendString(dst, level)
	dst = append(dst, `,"message":`...)

	dst = jsonl.AppendString(dst, p.Message)
	dst = append(dst, `,"command":"scanparse"`...)
	if p.Line != nil {
		dst = append(dst, `,"line":`...)
		dst = jsonl.AppendUint(dst, *p.Line)
		if p.Column != nil {
			dst = append(dst, `,"column":`...)
			dst = jsonl.AppendUint(dst, *p.Column)
		}
	}
	return append(dst, '}')
}
