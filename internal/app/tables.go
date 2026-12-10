package app

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/astr4liteEx/chainkit/term"

	"github.com/astr4liteEx/scanparse/internal/nessus"
)

// tableProfile names the kinds one command draws. Every command's output is
// the same records a pipe gets, so the two cannot drift (T1.2).
type tableProfile uint8

const (
	profileResults tableProfile = iota
	profileDiff
	profileItems
	profileAssets
	profileHosts
	profileScan
	profileAll
)

// kinds returns the tables this profile draws, in display order, followed by
// chainkit's shared kinds.
func (p tableProfile) kinds(diff bool) []term.KindTable {
	var own []term.KindTable
	switch p {
	case profileResults:
		own = resultTables(false)
	case profileDiff:
		own = resultTables(true)
	case profileItems:
		own = append(resultTables(false), itemTable())
	case profileAssets:
		own = assetTables()
	case profileHosts:
		own = []term.KindTable{nessusHostTable()}
	case profileScan:
		own = []term.KindTable{scanTable()}
	case profileAll:
		own = append(resultTables(diff), itemTable())
		own = append(own, assetTables()...)
		own = append(own, nessusHostTable(), scanTable(), nessusServiceTable(), scopeTable())
	}
	return append(own, term.SharedKinds()...)
}

// resultTables draws observations and lossless Results. diff adds the state
// and changed columns.
func resultTables(diff bool) []term.KindTable {
	columns := func(kind string) []term.Column {
		var cols []term.Column
		if diff {
			cols = append(cols,
				term.Column{Header: "STATE", Field: "diff.state", State: true},
			)
		}
		cols = append(cols,
			term.Column{Header: "HOST", Value: resultHost},
			term.Column{Header: "PORT", Value: resultPort},
			term.Column{Header: "SEVERITY", Value: resultSeverity, Severity: true},
			term.Column{Header: "CHECK", Value: resultCheck},
			term.Column{Header: "NAME", Value: resultTitle, Prose: 1},
		)
		if diff {
			cols = append(cols, term.Column{Header: "CHANGED", Value: resultChanged})
		}
		return cols
	}
	return []term.KindTable{
		{Kind: "observation", Noun: "result", Columns: columns("observation")},
		{Kind: "nessus-result", Noun: "result", Columns: columns("nessus-result")},
	}
}

// assetTables draws chainkit's host, component and service records.
func assetTables() []term.KindTable {
	return []term.KindTable{
		{Kind: "host", Noun: "host", Columns: []term.Column{
			{Header: "HOSTNAME", Field: "hostname", Prose: 1},
			{Header: "IPS", Value: joinList("ips")},
			{Header: "TYPE", Field: "type"},
			{Header: "ALIASES", Value: joinList("aliases")},
		}},
		{Kind: "component", Noun: "component", Columns: []term.Column{
			{Header: "HOST", Value: sharedHost},
			{Header: "TYPE", Field: "type"},
			{Header: "PRODUCT", Field: "product", Prose: 1},
			{Header: "VERSION", Field: "version"},
		}},
		{Kind: "service", Noun: "service", Columns: []term.Column{
			{Header: "HOST", Value: sharedHost},
			{Header: "PORT", Value: sharedPort},
			{Header: "NAME", Field: "name", Prose: 1},
			{Header: "VERSION", Field: "version"},
		}},
	}
}

func nessusHostTable() term.KindTable {
	return term.KindTable{Kind: "nessus-host", Noun: "host", Columns: []term.Column{
		{Header: "HOST", Value: func(m map[string]any) string {
			return losslessHost(objectAt(m, "host"))
		}},
		{Header: "IP", Value: func(m map[string]any) string {
			return stringAt(objectAt(m, "host"), "ip")
		}},
		{Header: "FQDN", Value: func(m map[string]any) string {
			return stringAt(objectAt(m, "host"), "fqdn")
		}},
		{Header: "OS", Value: func(m map[string]any) string {
			os := stringAt(objectAt(m, "properties"), "operating-system")
			line, _, _ := strings.Cut(os, "\n")
			return line
		}, Prose: 1},
		{Header: "RESULTS", Value: func(m map[string]any) string {
			return countAt(objectAt(m, "results"), "total")
		}, Right: true},
	}}
}

func scanTable() term.KindTable {
	return term.KindTable{Kind: "nessus-scan", Noun: "scan", Columns: []term.Column{
		{Header: "FILE", Field: "scan.file", Prose: 1},
		{Header: "NAME", Field: "name"},
		{Header: "POLICY", Field: "policy_name", Prose: 1},
		{Header: "NESSUS", Field: "nessus_version"},
		{Header: "HOSTS", Field: "hosts", Right: true},
		{Header: "RESULTS", Value: func(m map[string]any) string {
			return countAt(objectAt(m, "results"), "total")
		}, Right: true},
	}}
}

func itemTable() term.KindTable {
	return term.KindTable{Kind: "nessus-item", Noun: "item", Columns: []term.Column{
		{Header: "SEVERITY", Value: resultSeverity, Severity: true},
		{Header: "PLUGIN", Value: resultCheck, Right: true},
		{Header: "NAME", Field: "plugin_name", Prose: 1},
		{Header: "HOSTS", Value: func(m map[string]any) string {
			hosts, _ := m["hosts"].([]any)
			return strconv.Itoa(len(hosts))
		}, Right: true},
		{Header: "ENDPOINTS", Value: func(m map[string]any) string {
			hosts, _ := m["hosts"].([]any)
			n := 0
			for _, h := range hosts {
				obj, _ := h.(map[string]any)
				endpoints, _ := obj["endpoints"].([]any)
				n += len(endpoints)
			}
			return strconv.Itoa(n)
		}, Right: true},
	}}
}

func nessusServiceTable() term.KindTable {
	return term.KindTable{Kind: "nessus-service", Noun: "service", Columns: []term.Column{
		{Header: "HOST", Value: func(m map[string]any) string {
			return losslessHost(objectAt(m, "host"))
		}},
		{Header: "PORT", Value: resultPort},
		{Header: "SERVICE", Field: "svc_name", Prose: 1},
		{Header: "PLUGINS", Value: joinNumbers("plugin_ids")},
	}}
}

func scopeTable() term.KindTable {
	return term.KindTable{Kind: "scope", Noun: "scope", Columns: []term.Column{
		{Header: "HOST", Field: "host"},
	}}
}

// resultHost is the Host's best name, from an observation target or a
// lossless host member.
func resultHost(m map[string]any) string {
	if t := objectAt(m, "target"); t != nil {
		return firstString(t, "host", "ip")
	}
	return losslessHost(objectAt(m, "host"))
}

// losslessHost is fqdn, else ip, else name, as scope uses.
func losslessHost(h map[string]any) string {
	return firstString(h, "fqdn", "ip", "name")
}

func resultPort(m map[string]any) string {
	port := numberAt(m, "port")
	protocol := stringAt(m, "protocol")
	if t := objectAt(m, "target"); t != nil && (port == 0 || protocol == "") {
		if port == 0 {
			port = numberAt(t, "port")
		}
		if protocol == "" {
			protocol = stringAt(t, "protocol")
		}
	}
	if port == 0 {
		return "-"
	}
	if protocol == "" {
		return strconv.FormatUint(port, 10)
	}
	return fmt.Sprintf("%d/%s", port, protocol)
}

func resultSeverity(m map[string]any) string {
	if s := stringAt(m, "severity"); s != "" {
		return s
	}
	return nessus.SeverityName(uint8(numberAt(m, "severity")))
}

func resultCheck(m map[string]any) string {
	if s := stringAt(m, "check_id"); s != "" {
		return s
	}
	if id := numberAt(m, "plugin_id"); id > 0 {
		return strconv.FormatUint(id, 10)
	}
	return ""
}

func resultTitle(m map[string]any) string {
	return firstString(m, "title", "plugin_name")
}

func resultChanged(m map[string]any) string {
	changed, _ := objectAt(m, "diff")["changed"].([]any)
	parts := make([]string, 0, len(changed))
	for _, c := range changed {
		if s, ok := c.(string); ok && s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, ", ")
}

func sharedHost(m map[string]any) string {
	return firstString(m, "hostname", "ip")
}

func sharedPort(m map[string]any) string {
	return resultPort(m)
}

func joinList(key string) func(map[string]any) string {
	return func(m map[string]any) string {
		items, _ := m[key].([]any)
		parts := make([]string, 0, len(items))
		for _, item := range items {
			if s, ok := item.(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	}
}

func joinNumbers(key string) func(map[string]any) string {
	return func(m map[string]any) string {
		items, _ := m[key].([]any)
		parts := make([]string, 0, len(items))
		for _, item := range items {
			if n, ok := numberValue(item); ok && n > 0 {
				parts = append(parts, strconv.FormatUint(n, 10))
			}
		}
		return strings.Join(parts, ", ")
	}
}

func numberValue(v any) (uint64, bool) {
	switch v := v.(type) {
	case float64:
		return uint64(v), v > 0
	case int:
		return uint64(v), v > 0
	case json.Number:
		n, err := v.Int64()
		return uint64(n), err == nil && n > 0
	}
	return 0, false
}

func countAt(m map[string]any, key string) string {
	if n, ok := numberValue(m[key]); ok {
		return strconv.FormatUint(n, 10)
	}
	return "0"
}
