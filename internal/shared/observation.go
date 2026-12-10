// Package shared converts between scanparse's lossless nessus-result records
// and chainkit's scanner-neutral observation kind. Matching, diff and items
// use the shared view; --raw keeps the lossless records byte for byte.
package shared

import (
	"encoding/json/jsontext"
	"fmt"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/jsonobj"
	"github.com/astr4liteEx/scanparse/internal/nessus"
)

// Nessus is the scanner name in observations made from .nessus scans.
const Nessus = "nessus"

// Severities maps Nessus's numeric severity to the shared name, 0 upward.
var Severities = [...]record.Severity{
	record.SeverityInfo,
	record.SeverityLow,
	record.SeverityMedium,
	record.SeverityHigh,
	record.SeverityCritical,
}

var scannerPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// SeverityRank maps a shared severity name to Nessus's 0-4. Unknown names
// return false.
func SeverityRank(s record.Severity) (uint8, bool) {
	switch s {
	case record.SeverityInfo:
		return 0, true
	case record.SeverityLow:
		return 1, true
	case record.SeverityMedium:
		return 2, true
	case record.SeverityHigh:
		return 3, true
	case record.SeverityCritical:
		return 4, true
	}
	return 0, false
}

// SeverityName maps a Nessus 0-4 to the shared name. Values above 4 are
// critical, as the parser already caps them.
func SeverityName(rank uint8) record.Severity {
	if rank > 4 {
		rank = 4
	}
	return Severities[rank]
}

// FromResult builds the shared observation for one parsed Result. scan and
// host are the members of the lossless record; output includes plugin_output
// as evidence.
func FromResult(scan, host *jsonobj.Object, it nessus.ReportItem, output bool) *record.Observation {
	o := &record.Observation{
		Kind:          record.KindObservation,
		SchemaVersion: 1,
		Scanner:       Nessus,
		CheckID:       strconv.FormatUint(it.PluginID, 10),
		Title:         it.PluginName,
		Target:        targetOf(host, uint64(it.Port), it.Protocol),
		Severity:      SeverityName(it.Severity),
		Extra:         map[string]jsontext.Value{"scan": scanValue(scan)},
	}
	o.CVE = elementValues(it.Elements, "cve")
	o.CWE = elementValues(it.Elements, "cwe")
	o.CVSS = cvssFromElements(it.Elements)
	if output && it.PluginOutput != nil {
		o.Evidence = *it.PluginOutput
	}
	return o
}

// FromRaw builds the shared observation for a validated nessus-result
// object. Unknown members are not carried over: the lossless record is the
// place for scanner-specific data.
func FromRaw(obj *jsonobj.Object) (*record.Observation, error) {
	host, ok := objectMember(obj, "host")
	if !ok {
		return nil, fmt.Errorf("nessus-result has no host object")
	}
	scan, _ := objectMember(obj, "scan")
	elements, _ := objectMember(obj, "elements")
	o := &record.Observation{
		Kind:          record.KindObservation,
		SchemaVersion: 1,
		Scanner:       Nessus,
		CheckID:       strconv.FormatUint(uintMember(obj, "plugin_id"), 10),
		Title:         stringMember(obj, "plugin_name"),
		Target:        targetOf(host, uintMember(obj, "port"), stringMember(obj, "protocol")),
		Severity:      SeverityName(uint8(uintMember(obj, "severity"))),
	}
	if scan != nil {
		o.Extra = map[string]jsontext.Value{"scan": scanValue(scan)}
	}
	if elements != nil {
		o.CVE = elementValuesFromObject(elements, "cve")
		o.CWE = elementValuesFromObject(elements, "cwe")
		o.CVSS = cvssFromObject(elements)
	}
	if out, ok := stringValue(obj, "plugin_output"); ok {
		o.Evidence = out
	}
	return o, nil
}

// HostObject is the Host identity an observation carries, in the lossless
// host shape matching uses: name, ip and fqdn. target.host is the best name,
// so a dotted non-address host is treated as the fqdn too.
func HostObject(o *record.Observation) *jsonobj.Object {
	host := o.Target.Host
	h := jsonobj.Of(jsonobj.Member{Key: "name", Value: jsonobj.Str(host)})
	if o.Target.IP != "" {
		h.Set("ip", jsonobj.Str(o.Target.IP))
	}
	if host != "" && !isIP(host) && strings.Contains(host, ".") {
		h.Set("fqdn", jsonobj.Str(host))
	}
	return h
}

// ScanOf returns the observation's scan member, or null when it has none.
func ScanOf(o *record.Observation) jsonobj.Value {
	raw, ok := o.Extra["scan"]
	if !ok {
		return jsonobj.Null{}
	}
	v, err := jsonobj.Parse(raw)
	if err != nil {
		return jsonobj.Null{}
	}
	return v
}

// ToRaw builds a lossless nessus-result for an observation. It is lossy: the
// shared kind has no elements, family or service name. Observations without
// a numeric check_id cannot name a Nessus plugin and are refused.
func ToRaw(o *record.Observation, fallbackFile string) (*jsonobj.Object, error) {
	id, err := strconv.ParseUint(o.CheckID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("observation check_id %q is not a Nessus plugin ID", o.CheckID)
	}
	scan := ScanOf(o)
	if _, ok := scan.(*jsonobj.Object); !ok {
		scan = jsonobj.Of(jsonobj.Member{Key: "file", Value: jsonobj.Str(fallbackFile)})
	}
	severity := uint8(0)
	if rank, ok := SeverityRank(o.Severity); ok {
		severity = rank
	}
	obj := jsonobj.New()
	obj.Set("kind", jsonobj.Str("nessus-result"))
	obj.Set("schema_version", jsonobj.Uint(1))
	obj.Set("scan", scan)
	obj.Set("host", HostObject(o))
	obj.Set("port", jsonobj.Uint(uint64(o.Target.Port)))
	obj.Set("protocol", jsonobj.Str(string(o.Target.Protocol)))
	obj.Set("svc_name", jsonobj.Str(""))
	obj.Set("severity", jsonobj.Uint(uint64(severity)))
	obj.Set("plugin_id", jsonobj.Uint(id))
	obj.Set("plugin_name", jsonobj.Str(o.Title))
	obj.Set("plugin_family", jsonobj.Str(""))
	obj.Set("elements", rawElements(o))
	if o.Evidence != "" {
		obj.Set("plugin_output", jsonobj.Str(o.Evidence))
	}
	return obj, nil
}

// Validate checks the required members and ranges chainkit's Go type does
// not enforce. The JSON schema remains the authority; this is enough to
// refuse a record the verbs cannot use.
func Validate(o *record.Observation) error {
	switch {
	case o.Scanner == "":
		return fmt.Errorf("observation has no scanner")
	case !scannerPattern.MatchString(o.Scanner):
		return fmt.Errorf("observation scanner %q is not lowercase", o.Scanner)
	case o.CheckID == "":
		return fmt.Errorf("observation has no check_id")
	case o.Title == "":
		return fmt.Errorf("observation has no title")
	case o.Target.Host == "":
		return fmt.Errorf("observation has no target.host")
	case o.Target.Port < 0 || o.Target.Port > 65535:
		return fmt.Errorf("observation target.port %d is not 1-65535", o.Target.Port)
	case o.Target.Protocol != "" && o.Target.Protocol != record.ProtocolTCP && o.Target.Protocol != record.ProtocolUDP:
		return fmt.Errorf("observation target.protocol %q is not tcp or udp", o.Target.Protocol)
	}
	if o.Severity != "" {
		if _, ok := SeverityRank(o.Severity); !ok {
			return fmt.Errorf("observation severity %q is not info, low, medium, high or critical", o.Severity)
		}
	}
	return nil
}

// targetOf builds the observation target from a lossless host member.
func targetOf(host *jsonobj.Object, port uint64, protocol string) record.ObservationTarget {
	name := stringMember(host, "name")
	ip := stringMember(host, "ip")
	fqdn := stringMember(host, "fqdn")
	best := fqdn
	if best == "" {
		best = ip
	}
	if best == "" {
		best = name
	}
	t := record.ObservationTarget{Host: best, IP: ip}
	if port >= 1 && port <= 65535 {
		t.Port = int(port)
	}
	if protocol == "tcp" || protocol == "udp" {
		t.Protocol = record.Protocol(protocol)
	}
	return t
}

func rawElements(o *record.Observation) *jsonobj.Object {
	e := jsonobj.New()
	if len(o.CVE) > 0 {
		e.Set("cve", stringsValue(o.CVE))
	}
	if len(o.CWE) > 0 {
		e.Set("cwe", stringsValue(o.CWE))
	}
	if o.CVSS != nil {
		if o.CVSS.Score != nil {
			e.Set("cvss3_base_score", jsonobj.Array{jsonobj.Str(formatNumber(*o.CVSS.Score))})
		}
		if o.CVSS.Vector != "" {
			e.Set("cvss3_vector", jsonobj.Array{jsonobj.Str(o.CVSS.Vector)})
		}
	}
	return e
}

func scanValue(scan *jsonobj.Object) jsontext.Value {
	if scan == nil {
		return nil
	}
	return jsontext.Value(jsonobj.Append(nil, scan))
}

func cvssFromElements(elements []nessus.Element) *record.CVSS {
	return cvss(elementValues(elements, "cvss3_base_score"), elementValues(elements, "cvss_base_score"),
		elementValues(elements, "cvss3_vector"), elementValues(elements, "cvss_vector"))
}

func cvssFromObject(elements *jsonobj.Object) *record.CVSS {
	return cvss(elementValuesFromObject(elements, "cvss3_base_score"), elementValuesFromObject(elements, "cvss_base_score"),
		elementValuesFromObject(elements, "cvss3_vector"), elementValuesFromObject(elements, "cvss_vector"))
}

func cvss(scores3, scores, vectors3, vectors []string) *record.CVSS {
	score := ""
	for _, s := range append(scores3, scores...) {
		if _, err := strconv.ParseFloat(s, 64); err == nil {
			score = s
			break
		}
	}
	vector := ""
	for _, v := range append(vectors3, vectors...) {
		if v != "" {
			vector = v
			break
		}
	}
	if score == "" && vector == "" {
		return nil
	}
	c := &record.CVSS{Vector: vector}
	if score != "" {
		if f, err := strconv.ParseFloat(score, 64); err == nil {
			c.Score = &f
		}
	}
	return c
}

func formatNumber(f float64) string {
	if f == math.Trunc(f) {
		return strconv.FormatFloat(f, 'f', 1, 64)
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

func stringsValue(values []string) jsonobj.Array {
	a := make(jsonobj.Array, len(values))
	for i, v := range values {
		a[i] = jsonobj.Str(v)
	}
	return a
}

func elementValues(elements []nessus.Element, name string) []string {
	for _, e := range elements {
		if e.Name == name {
			return unique(e.Values)
		}
	}
	return nil
}

func elementValuesFromObject(elements *jsonobj.Object, name string) []string {
	v, ok := elements.Get(name)
	if !ok {
		return nil
	}
	a, ok := jsonobj.AsArray(v)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range a {
		if s, ok := jsonobj.AsString(item); ok && s != "" {
			out = append(out, s)
		}
	}
	return unique(out)
}

func unique(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isIP(s string) bool { return net.ParseIP(s) != nil }

func stringMember(o *jsonobj.Object, key string) string {
	s, _ := stringValue(o, key)
	return s
}

func stringValue(o *jsonobj.Object, key string) (string, bool) {
	v, ok := o.Get(key)
	if !ok {
		return "", false
	}
	return jsonobj.AsString(v)
}

func uintMember(o *jsonobj.Object, key string) uint64 {
	v, _ := o.Get(key)
	n, _ := jsonobj.AsUint(v)
	return n
}

func objectMember(o *jsonobj.Object, key string) (*jsonobj.Object, bool) {
	v, ok := o.Get(key)
	if !ok {
		return nil, false
	}
	return jsonobj.AsObject(v)
}
