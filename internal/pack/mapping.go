package pack

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/astr4liteEx/scanparse/internal/diag"
)

// MaxLine is the longest JSONL or fixture line a mapping reads: 16 MiB.
const MaxLine = 16 << 20

// EmitStream maps a scan to shared observation records.
func (p *Pack) EmitStream(w io.Writer, path string, src io.Reader, d *diag.Diag) {
	if p.Mapping == nil || !p.Capabilities.Stream {
		d.Error(diag.Path(path), string(p.ID)+" has no stream mapping")
		return
	}
	p.run(w, path, src, p.Mapping.Stream, d)
}

// EmitAssets maps a scan to shared host, component and service records. When
// packages is true a package mapping is emitted too.
func (p *Pack) EmitAssets(w io.Writer, path string, src io.Reader, packages bool, d *diag.Diag) {
	if p.Mapping == nil || !p.Capabilities.Assets {
		d.Error(diag.Path(path), string(p.ID)+" has no asset mapping")
		return
	}
	rules := p.Mapping.Assets
	if packages && p.Capabilities.Packages {
		rules = append(append([]Rule{}, rules...), p.Mapping.Packages...)
	}
	p.run(w, path, src, rules, d)
}

// run dispatches to the format reader.
func (p *Pack) run(w io.Writer, path string, src io.Reader, rules []Rule, d *diag.Diag) {
	switch p.Input {
	case "xml":
		p.runXML(w, path, src, rules, d)
	case "json":
		p.runJSON(w, path, src, rules, d)
	case "jsonl":
		p.runJSONL(w, path, src, rules, d)
	case "csv":
		p.runCSV(w, path, src, rules, d)
	default:
		d.Error(diag.Path(path), "unknown input format "+p.Input)
	}
}

// extractor reads one member path from the current record's native shape.
type extractor func(path string) (values []any, present bool)

// buildRecord maps one rule's members and returns a shared record.
func (p *Pack) buildRecord(rule Rule, scopes map[string]map[string]any, from extractor) (map[string]any, error) {
	rec := map[string]any{
		"kind":           rule.Kind,
		"schema_version": 1,
		"scanner":        p.ID,
	}
	for _, name := range sortedKeys(rule.Members) {
		spec := rule.Members[name]
		value, present, err := spec.resolve(scopes, from)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", name, err)
		}
		if !present {
			continue
		}
		setMember(rec, name, value)
	}
	if err := validateRecord(rule.Kind, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func setMember(rec map[string]any, name string, value any) {
	parts := strings.Split(name, ".")
	cur := rec
	for _, part := range parts[:len(parts)-1] {
		next, ok := cur[part].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[part] = next
		}
		cur = next
	}
	cur[parts[len(parts)-1]] = value
}

// resolve applies the value spec's source and conversions.
func (s ValueSpec) resolve(scopes map[string]map[string]any, from extractor) (any, bool, error) {
	var raw []any
	present := false
	switch {
	case s.From != "":
		ruleName, member := splitFrom(s.From)
		scope := scopes[ruleName]
		if scope != nil {
			if v, ok := memberValue(scope, member); ok && v != nil {
				raw = []any{v}
				present = true
			}
		}
	case s.Value != nil:
		v, err := decodeRaw(*s.Value)
		if err != nil {
			return nil, false, err
		}
		raw = []any{v}
		present = true
	default:
		raw, present = from(s.Path)
	}
	if present {
		var flat []any
		for _, v := range raw {
			if arr, ok := v.([]any); ok {
				if s.Many {
					flat = append(flat, arr...)
				} else if len(arr) > 0 {
					flat = append(flat, arr[0])
				}
				continue
			}
			flat = append(flat, v)
		}
		raw = flat
		filtered := raw[:0]
		for _, v := range raw {
			if v == nil {
				continue
			}
			filtered = append(filtered, v)
		}
		raw = filtered
		if len(raw) == 0 {
			present = false
		}
	}
	// values maps a source spelling to a shared value; null drops it.
	if present && len(s.Values) > 0 {
		var mapped []any
		dropped := false
		for _, v := range raw {
			key := spelling(v)
			if encoded, ok := s.Values[key]; ok {
				replacement, err := decodeRaw(encoded)
				if err != nil {
					return nil, false, err
				}
				if replacement == nil {
					dropped = true
					continue
				}
				mapped = append(mapped, replacement)
				continue
			}
			if s.Default != nil {
				replacement, err := decodeRaw(*s.Default)
				if err != nil {
					return nil, false, err
				}
				if replacement == nil {
					dropped = true
					continue
				}
				mapped = append(mapped, replacement)
				continue
			}
			mapped = append(mapped, v)
		}
		if dropped && len(mapped) == 0 {
			return nil, false, nil
		}
		raw = mapped
	}
	if !present && s.Default != nil {
		v, err := decodeRaw(*s.Default)
		if err != nil {
			return nil, false, err
		}
		raw = []any{v}
		present = true
	}
	if !present {
		if s.Optional {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("source is missing")
	}
	splitApplied := false
	if s.Split != nil {
		splitApplied = true
		var split []any
		for _, v := range raw {
			text, ok := scalarString(v)
			if !ok {
				return nil, false, fmt.Errorf("split needs a string, not %T", v)
			}
			for _, piece := range strings.Split(text, *s.Split) {
				piece = strings.TrimSpace(piece)
				if piece != "" {
					split = append(split, piece)
				}
			}
		}
		raw = split
	}
	var converted []any
	for _, v := range raw {
		cv, err := convert(v, s.Type, s.Time)
		if err != nil {
			return nil, false, err
		}
		if text, ok := cv.(string); ok {
			if s.Trim {
				text = strings.TrimSpace(text)
			}
			if s.Lowercase {
				text = strings.ToLower(text)
			}
			cv = text
		}
		converted = append(converted, cv)
	}
	if len(converted) == 0 {
		if s.Optional {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("source is missing")
	}
	if s.Many || splitApplied {
		return uniqueValues(converted), true, nil
	}
	if len(converted) > 1 {
		return converted[0], true, nil
	}
	return converted[0], true, nil
}

func splitFrom(from string) (string, string) {
	parts := strings.SplitN(from, ".", 2)
	if len(parts) != 2 {
		return from, ""
	}
	return parts[0], parts[1]
}

func memberValue(rec map[string]any, path string) (any, bool) {
	cur := any(rec)
	for _, part := range strings.Split(path, ".") {
		object, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = object[part]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func decodeRaw(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func spelling(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return string(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case nil:
		return "null"
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func scalarString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return string(x), true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	}
	return "", false
}

func convert(v any, typ, timeKind string) (any, error) {
	if timeKind != "" {
		return convertTime(v, timeKind)
	}
	switch typ {
	case "", "string":
		if s, ok := scalarString(v); ok {
			return s, nil
		}
		if s, ok := v.(string); ok {
			return s, nil
		}
		return nil, fmt.Errorf("value %v is not a string", v)
	case "integer":
		switch x := v.(type) {
		case json.Number:
			n, err := x.Int64()
			if err != nil {
				return nil, fmt.Errorf("%s is not an integer", x)
			}
			return json.Number(strconv.FormatInt(n, 10)), nil
		case string:
			n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%q is not an integer", x)
			}
			return json.Number(strconv.FormatInt(n, 10)), nil
		}
		return nil, fmt.Errorf("value %v is not an integer", v)
	case "number":
		switch x := v.(type) {
		case json.Number:
			if _, err := x.Float64(); err != nil {
				return nil, fmt.Errorf("%s is not a number", x)
			}
			return x, nil
		case string:
			f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
			if err != nil {
				return nil, fmt.Errorf("%q is not a number", x)
			}
			return json.Number(strconv.FormatFloat(f, 'f', -1, 64)), nil
		}
		return nil, fmt.Errorf("value %v is not a number", v)
	case "boolean":
		switch x := v.(type) {
		case bool:
			return x, nil
		case string:
			switch strings.ToLower(strings.TrimSpace(x)) {
			case "true", "1", "yes":
				return true, nil
			case "false", "0", "no":
				return false, nil
			}
		case json.Number:
			if x == "0" {
				return false, nil
			}
			if x == "1" {
				return true, nil
			}
		}
		return nil, fmt.Errorf("value %v is not a boolean", v)
	}
	return nil, fmt.Errorf("unknown type %q", typ)
}

func convertTime(v any, kind string) (any, error) {
	var t time.Time
	switch kind {
	case "rfc3339":
		s, ok := scalarString(v)
		if !ok {
			return nil, fmt.Errorf("time value is not a string")
		}
		parsed, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return nil, fmt.Errorf("%q is not RFC 3339", s)
		}
		t = parsed
	case "unix", "unix_ms":
		var n int64
		switch x := v.(type) {
		case json.Number:
			var err error
			n, err = x.Int64()
			if err != nil {
				return nil, fmt.Errorf("%s is not a Unix time", x)
			}
		case string:
			var err error
			n, err = strconv.ParseInt(strings.TrimSpace(x), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%q is not a Unix time", x)
			}
		default:
			return nil, fmt.Errorf("value %v is not a Unix time", v)
		}
		if kind == "unix_ms" {
			t = time.UnixMilli(n)
		} else {
			t = time.Unix(n, 0)
		}
	}
	return t.UTC().Format(time.RFC3339), nil
}

func uniqueValues(values []any) []any {
	seen := map[string]bool{}
	out := make([]any, 0, len(values))
	for _, v := range values {
		key := spelling(v)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, v)
	}
	return out
}

// writeRecord writes one shared record as one JSON line.
func writeRecord(w io.Writer, rec map[string]any) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// validateRecord checks the shared schema fields scanparse relies on.
func validateRecord(kind string, rec map[string]any) error {
	switch kind {
	case "observation":
		checkID, _ := rec["check_id"].(string)
		title, _ := rec["title"].(string)
		if checkID == "" {
			return fmt.Errorf("observation has no check_id")
		}
		if title == "" {
			return fmt.Errorf("observation has no title")
		}
		target, ok := rec["target"].(map[string]any)
		if !ok {
			return fmt.Errorf("observation has no target")
		}
		if host, _ := target["host"].(string); host == "" {
			return fmt.Errorf("observation has no target.host")
		}
		if v, ok := target["port"]; ok {
			if err := checkPort(v); err != nil {
				return fmt.Errorf("observation target.port: %v", err)
			}
		}
		if v, ok := target["protocol"]; ok {
			if err := checkProtocol(v); err != nil {
				return fmt.Errorf("observation target.protocol: %v", err)
			}
		}
		if v, ok := rec["severity"]; ok {
			s, _ := v.(string)
			switch s {
			case "info", "low", "medium", "high", "critical":
			default:
				return fmt.Errorf("observation severity %q is not info, low, medium, high or critical", s)
			}
		}
		for _, member := range []string{"cve", "cwe"} {
			if v, ok := rec[member]; ok {
				if err := checkStringArray(v, member); err != nil {
					return err
				}
			}
		}
	case "host":
		if !hasAny(rec, "hostname", "ips", "macs") {
			return fmt.Errorf("host has no hostname, ips or macs")
		}
		for _, member := range []string{"aliases", "ips", "macs"} {
			if v, ok := rec[member]; ok {
				if err := checkStringArray(v, member); err != nil {
					return err
				}
			}
		}
	case "component":
		t, _ := rec["type"].(string)
		switch t {
		case "os", "hardware", "software":
		default:
			return fmt.Errorf("component type %q is not os, hardware or software", t)
		}
		if !hasAny(rec, "hostname", "ip") {
			return fmt.Errorf("component has no hostname or ip")
		}
		if !hasAny(rec, "product", "manufacturer", "model", "cpe", "product_id") {
			return fmt.Errorf("component names no product, manufacturer, model, cpe or product_id")
		}
		if v, ok := rec["port"]; ok {
			if err := checkPort(v); err != nil {
				return fmt.Errorf("component port: %v", err)
			}
		}
	case "service":
		if !hasAny(rec, "hostname", "ip") {
			return fmt.Errorf("service has no hostname or ip")
		}
		if v, ok := rec["port"]; !ok {
			return fmt.Errorf("service has no port")
		} else if err := checkPort(v); err != nil {
			return fmt.Errorf("service port: %v", err)
		}
		if v, ok := rec["protocol"]; !ok {
			return fmt.Errorf("service has no protocol")
		} else if err := checkProtocol(v); err != nil {
			return fmt.Errorf("service protocol: %v", err)
		}
	}
	return nil
}

func hasAny(rec map[string]any, members ...string) bool {
	for _, m := range members {
		if v, ok := rec[m]; ok && v != nil {
			switch x := v.(type) {
			case string:
				if x != "" {
					return true
				}
			case []any:
				if len(x) > 0 {
					return true
				}
			default:
				return true
			}
		}
	}
	return false
}

func checkStringArray(v any, member string) error {
	arr, ok := v.([]any)
	if !ok {
		return fmt.Errorf("%s must be an array", member)
	}
	for _, item := range arr {
		if _, ok := item.(string); !ok {
			return fmt.Errorf("%s must contain strings", member)
		}
	}
	return nil
}

func checkPort(v any) error {
	var n int64
	switch x := v.(type) {
	case json.Number:
		var err error
		n, err = x.Int64()
		if err != nil {
			return fmt.Errorf("%s is not an integer", x)
		}
	case string:
		var err error
		n, err = strconv.ParseInt(x, 10, 64)
		if err != nil {
			return fmt.Errorf("%q is not an integer", x)
		}
	case int:
		n = int64(x)
	default:
		return fmt.Errorf("value is not an integer")
	}
	if n < 1 || n > 65535 {
		return fmt.Errorf("%d is not 1-65535", n)
	}
	return nil
}

func checkProtocol(v any) error {
	s, _ := v.(string)
	if s != "tcp" && s != "udp" {
		return fmt.Errorf("%q is not tcp or udp", s)
	}
	return nil
}

// runJSONL reads one object per non-blank line.
func (p *Pack) runJSONL(w io.Writer, path string, src io.Reader, rules []Rule, d *diag.Diag) {
	scanner := bufio.NewScanner(src)
	scanner.Buffer(make([]byte, 64<<10), MaxLine)
	line := 0
	for scanner.Scan() {
		line++
		text := bytes.TrimSpace(scanner.Bytes())
		if len(text) == 0 {
			continue
		}
		var obj any
		dec := json.NewDecoder(bytes.NewReader(text))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil {
			d.Error(diag.Line(path, uint64(line)), "invalid JSON: "+err.Error())
			continue
		}
		object, ok := obj.(map[string]any)
		if !ok {
			d.Error(diag.Line(path, uint64(line)), "JSONL line is not an object")
			continue
		}
		p.emitJSONRules(w, path, rules, object, nil, d, line)
	}
	if err := scanner.Err(); err != nil {
		if err == bufio.ErrTooLong {
			d.Error(diag.Path(path), fmt.Sprintf("line longer than %d MiB", MaxLine/(1<<20)))
			return
		}
		d.Error(diag.Path(path), "can't read: "+err.Error())
	}
}

// runJSON reads one JSON document and maps every selected object.
func (p *Pack) runJSON(w io.Writer, path string, src io.Reader, rules []Rule, d *diag.Diag) {
	dec := json.NewDecoder(src)
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		d.Error(diag.Path(path), "invalid JSON: "+err.Error())
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		d.Error(diag.Path(path), "invalid JSON: trailing data after the document")
		return
	}
	p.emitJSONRules(w, path, rules, root, nil, d, 0)
}

// emitJSONRules emits the rules whose parent is already in scopes, recursively.
func (p *Pack) emitJSONRules(w io.Writer, path string, rules []Rule, root any, scopes map[string]map[string]any, d *diag.Diag, line int) {
	if scopes == nil {
		scopes = map[string]map[string]any{}
	}
	for i := range rules {
		rule := rules[i]
		if rule.Parent != "" {
			continue
		}
		p.emitJSONRule(w, path, rules, i, root, scopes, d, line)
	}
}

func (p *Pack) emitJSONRule(w io.Writer, path string, rules []Rule, index int, root any, scopes map[string]map[string]any, d *diag.Diag, line int) {
	rule := rules[index]
	selected := selectPointer(root, rule.Foreach)
	for _, value := range selected {
		emitted, ok := p.emitOne(w, path, rule, scopes, func(member string) ([]any, bool) {
			values := resolvePointer(value, member)
			return values, len(values) > 0
		}, d, line)
		if !ok {
			continue
		}
		if rule.Name != "" {
			scopes[rule.Name] = emitted
		}
		for j := index + 1; j < len(rules); j++ {
			if rules[j].Parent == rule.Name {
				p.emitJSONRule(w, path, rules, j, value, scopes, d, line)
			}
		}
	}
}

func (p *Pack) emitOne(w io.Writer, path string, rule Rule, scopes map[string]map[string]any, from extractor, d *diag.Diag, line int) (map[string]any, bool) {
	rec, err := p.buildRecord(rule, scopes, from)
	if err != nil {
		loc := diag.Path(path)
		if line > 0 {
			loc = diag.Line(path, uint64(line))
		}
		d.ErrorRule(loc, "pack.mapping", fmt.Sprintf("%s record dropped: %v", rule.Kind, err))
		return nil, false
	}
	if err := writeRecord(w, rec); err != nil {
		d.Error(diag.Path(path), "can't write: "+err.Error())
		return nil, false
	}
	return rec, true
}

// runCSV reads RFC 4180 rows with a header.
func (p *Pack) runCSV(w io.Writer, path string, src io.Reader, rules []Rule, d *diag.Diag) {
	reader := csv.NewReader(src)
	reader.FieldsPerRecord = -1
	header, err := reader.Read()
	if err != nil {
		if err == io.EOF {
			d.Error(diag.Path(path), "CSV input has no header")
			return
		}
		d.Error(diag.Path(path), "CSV header: "+err.Error())
		return
	}
	index := map[string]int{}
	for i, name := range header {
		if _, ok := index[name]; ok {
			d.Error(diag.Path(path), fmt.Sprintf("CSV header repeats %q", name))
			return
		}
		index[name] = i
	}
	line := 1
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		line++
		if err != nil {
			d.Error(diag.Line(path, uint64(reader.InputOffset())), "CSV row: "+err.Error())
			return
		}
		scopes := map[string]map[string]any{}
		for i := range rules {
			rule := rules[i]
			emitted, ok := p.emitOne(w, path, rule, scopes, func(member string) ([]any, bool) {
				at, ok := index[member]
				if !ok || at >= len(row) {
					return nil, false
				}
				return []any{row[at]}, true
			}, d, line)
			if ok && rule.Name != "" {
				scopes[rule.Name] = emitted
			}
		}
	}
}
