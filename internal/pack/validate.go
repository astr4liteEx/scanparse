package pack

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var allowedMembers = map[string]map[string]bool{
	"observation": setOf(
		"check_id", "title", "target.host", "target.ip", "target.port", "target.protocol",
		"target.url", "severity", "cve", "cwe", "cvss.score", "cvss.vector", "product.name",
		"product.cpe", "product.version", "product.fixed_version", "evidence", "observed_at",
	),
	"host": setOf("hostname", "aliases", "ips", "macs", "type", "observed_at"),
	"component": setOf(
		"type", "hostname", "ip", "manufacturer", "model", "virtual", "product", "version",
		"edition", "build", "cpe", "product_id", "release", "backported", "path", "port",
		"protocol", "package.manager", "package.architecture", "detected", "candidates",
		"confidence", "observed_at",
	),
	"service": setOf("hostname", "ip", "port", "protocol", "name", "product", "version", "observed_at"),
}

func setOf(values ...string) map[string]bool {
	m := make(map[string]bool, len(values))
	for _, v := range values {
		m[v] = true
	}
	return m
}

// Required reports whether a rule declares the members its shared kind needs.
func requiredProblems(kind string, members map[string]ValueSpec) []string {
	has := func(name string) bool { _, ok := members[name]; return ok }
	switch kind {
	case "observation":
		var missing []string
		for _, name := range []string{"check_id", "title", "target.host"} {
			if !has(name) {
				missing = append(missing, name)
			}
		}
		return missing
	case "host":
		if !has("hostname") && !has("ips") && !has("macs") {
			return []string{"one of hostname, ips or macs"}
		}
	case "component":
		var missing []string
		if !has("type") {
			missing = append(missing, "type")
		}
		if !has("hostname") && !has("ip") {
			missing = append(missing, "one of hostname or ip")
		}
		if !has("product") && !has("manufacturer") && !has("model") && !has("cpe") && !has("product_id") {
			missing = append(missing, "one of product, manufacturer, model, cpe or product_id")
		}
		return missing
	case "service":
		var missing []string
		for _, name := range []string{"port", "protocol"} {
			if !has(name) {
				missing = append(missing, name)
			}
		}
		if !has("hostname") && !has("ip") {
			missing = append(missing, "one of hostname or ip")
		}
		return missing
	}
	return nil
}

func (p *Pack) validateMapping(add func(string, string, ...any)) {
	m := p.Mapping
	if m == nil {
		return
	}
	sections := []struct {
		name string
		on   bool
		kind map[string]bool
		list []Rule
	}{
		{"stream", p.Capabilities.Stream, setOf("observation"), m.Stream},
		{"assets", p.Capabilities.Assets, setOf("host", "component", "service"), m.Assets},
		{"packages", p.Capabilities.Packages, setOf("component"), m.Packages},
	}
	for _, section := range sections {
		if !section.on {
			if len(section.list) > 0 {
				add("pack.mapping", "mapping.%s appears without capabilities.%s", section.name, section.name)
			}
			continue
		}
		if len(section.list) == 0 {
			add("pack.mapping", "capabilities.%s needs mapping.%s", section.name, section.name)
			continue
		}
		if len(section.list) > 64 {
			add("pack.mapping", "mapping.%s has more than 64 rules", section.name)
			continue
		}
		names := map[string]int{}
		for i := range section.list {
			r := section.list[i]
			if r.Name != "" {
				if _, ok := names[r.Name]; ok {
					add("pack.mapping", "mapping.%s rule name %q is repeated", section.name, r.Name)
				}
				names[r.Name] = i
			}
		}
		for i := range section.list {
			p.validateRule(section.name, section.kind, section.list, i, names, add)
		}
	}
}

func (p *Pack) validateRule(section string, kinds map[string]bool, rules []Rule, i int, names map[string]int, add func(string, string, ...any)) {
	r := rules[i]
	where := fmt.Sprintf("mapping.%s[%d]", section, i)
	if r.Name != "" && !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`).MatchString(r.Name) {
		add("pack.mapping", "%s.name %q is not a stable name", where, r.Name)
	}
	if !kinds[r.Kind] {
		add("pack.mapping", "%s.kind %q is not allowed in %s", where, r.Kind, section)
	}
	if r.Parent != "" {
		at, ok := names[r.Parent]
		if !ok || at >= i {
			add("pack.mapping", "%s.parent %q is not an earlier rule", where, r.Parent)
		}
		// Parent depth is at most four.
		depth, cur := 1, r
		for cur.Parent != "" {
			at, ok := names[cur.Parent]
			if !ok || at >= i || depth > 4 {
				break
			}
			depth++
			cur = rules[at]
		}
		if depth > 4 {
			add("pack.mapping", "%s.parent nests deeper than four levels", where)
		}
	}
	p.validateRuleSelect(section, where, r, add)
	if len(r.Members) == 0 || len(r.Members) > 64 {
		add("pack.mapping", "%s.members must have 1 to 64 entries", where)
	}
	for _, missing := range requiredProblems(r.Kind, r.Members) {
		add("pack.mapping", "%s (%s) does not declare required member %s", where, r.Kind, missing)
	}
	for _, name := range sortedKeys(r.Members) {
		spec := r.Members[name]
		if !strings.HasPrefix(name, "x-") && !allowedMembers[r.Kind][name] {
			add("pack.mapping", "%s.members.%s is not a %s member", where, name, r.Kind)
			continue
		}
		p.validateSpec(section, where+"."+name, r, name, spec, add)
	}
}

func (p *Pack) validateRuleSelect(section, where string, r Rule, add func(string, string, ...any)) {
	switch p.Input {
	case "xml":
		relative := r.Parent != ""
		if err := checkXMLPath(r.Foreach, relative); err != nil {
			add("pack.mapping", "%s.foreach: %v", where, err)
		}
	case "json":
		if r.Foreach == "" {
			add("pack.mapping", "%s.foreach is required for JSON", where)
		} else if err := checkJSONPointer(r.Foreach, true); err != nil {
			add("pack.mapping", "%s.foreach: %v", where, err)
		}
	case "jsonl":
		if r.Parent != "" {
			add("pack.mapping", "%s.parent is not allowed for JSONL", where)
		}
		if r.Foreach != "" {
			if err := checkJSONPointer(r.Foreach, false); err != nil {
				add("pack.mapping", "%s.foreach: %v", where, err)
			}
		}
	case "csv":
		if r.Parent != "" {
			add("pack.mapping", "%s.parent is not allowed for CSV", where)
		}
		if r.Foreach != "" && r.Foreach != "rows" {
			add("pack.mapping", "%s.foreach %q is not rows", where, r.Foreach)
		}
	}
}

func (p *Pack) validateSpec(section, where string, rule Rule, member string, spec ValueSpec, add func(string, string, ...any)) {
	sources := 0
	if spec.Path != "" {
		sources++
	}
	if spec.From != "" {
		sources++
	}
	if spec.Value != nil {
		sources++
	}
	if sources != 1 {
		add("pack.mapping", "%s needs exactly one of path, from or value", where)
	}
	if spec.Path != "" {
		switch p.Input {
		case "xml":
			if err := checkXMLMemberPath(spec.Path); err != nil {
				add("pack.mapping", "%s.path: %v", where, err)
			}
		case "json", "jsonl":
			if err := checkJSONPointer(spec.Path, false); err != nil {
				add("pack.mapping", "%s.path: %v", where, err)
			}
		case "csv":
			if strings.ContainsAny(spec.Path, ",\r\n") || spec.Path == "" {
				add("pack.mapping", "%s.path %q is not a CSV header name", where, spec.Path)
			}
		}
	}
	if spec.From != "" {
		parts := strings.SplitN(spec.From, ".", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			add("pack.mapping", "%s.from %q is not <rule>.<member>", where, spec.From)
		}
	}
	if spec.Value != nil {
		if !isScalar(*spec.Value) {
			add("pack.mapping", "%s.value must be a JSON scalar", where)
		}
	}
	if spec.Default != nil && !isScalar(*spec.Default) {
		add("pack.mapping", "%s.default must be a JSON scalar", where)
	}
	switch spec.Type {
	case "", "string", "integer", "number", "boolean":
	default:
		add("pack.mapping", "%s.type %q is unknown", where, spec.Type)
	}
	switch spec.Time {
	case "", "rfc3339", "unix", "unix_ms":
	default:
		add("pack.mapping", "%s.time %q is unknown", where, spec.Time)
	}
	if spec.Split != nil {
		if *spec.Split == "" {
			add("pack.mapping", "%s.split is empty", where)
		}
		if spec.Many {
			add("pack.mapping", "%s.split cannot be combined with many", where)
		}
	}
	for key := range spec.Values {
		if key == "" {
			add("pack.mapping", "%s.values has an empty key", where)
		}
	}
	if rule.Kind == "component" && member == "type" {
		if spec.Value == nil {
			// A dynamic type is allowed; the value is checked per record.
		} else if !isStringJSON(*spec.Value) {
			add("pack.mapping", "%s.type value must be a string", where)
		}
	}
}

func isScalar(raw json.RawMessage) bool {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 {
		return false
	}
	switch raw[0] {
	case '{', '[':
		return false
	}
	return true
}

func isStringJSON(raw json.RawMessage) bool {
	var s string
	return json.Unmarshal(raw, &s) == nil
}

var (
	xmlNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:-]*$`)
	xmlPredPattern = regexp.MustCompile(`^(?:[0-9]+|@[A-Za-z_][A-Za-z0-9_.:-]*(?:=(?:'[^']*'|"[^"]*"))?)$`)
)

// checkXMLPath validates the bounded XML location subset. An absolute path
// starts at the document root; a relative path appears under a parent rule.
func checkXMLPath(path string, relative bool) error {
	if path == "" {
		return fmt.Errorf("path is empty")
	}
	if strings.ContainsAny(path, "|()$") || strings.Contains(path, "::") || strings.Contains(path, "//") {
		return fmt.Errorf("path %q uses an unsupported XPath form", path)
	}
	abs := strings.HasPrefix(path, "/")
	if abs == relative {
		if relative {
			return fmt.Errorf("path %q is absolute; a child rule needs a relative path", path)
		}
		return fmt.Errorf("path %q is relative; a root rule needs an absolute path", path)
	}
	if abs {
		path = path[1:]
	}
	return checkXMLSteps(path, true)
}

// checkXMLMemberPath validates a relative XML member path. It may end at an
// element, @attribute or text().
func checkXMLMemberPath(path string) error {
	if path == "" {
		return fmt.Errorf("path is empty")
	}
	if strings.HasPrefix(path, "/") {
		return fmt.Errorf("path %q is absolute; a member path is relative", path)
	}
	steps, err := splitXMLSteps(path)
	if err != nil {
		return err
	}
	if len(steps) == 0 {
		return fmt.Errorf("path is empty")
	}
	last := steps[len(steps)-1]
	if last == "text()" || strings.HasPrefix(last, "@") {
		steps = steps[:len(steps)-1]
	}
	if len(steps) == 0 {
		return nil
	}
	return checkXMLSteps(strings.Join(steps, "/"), true)
}

func splitXMLSteps(path string) ([]string, error) {
	if strings.ContainsAny(path, "|()$") || strings.Contains(path, "::") || strings.Contains(path, "//") {
		return nil, fmt.Errorf("path %q uses an unsupported XPath form", path)
	}
	parts := strings.Split(path, "/")
	for _, p := range parts {
		if p == "" {
			return nil, fmt.Errorf("path %q has an empty step", path)
		}
	}
	return parts, nil
}

func checkXMLSteps(path string, allowDescend bool) error {
	if path == "" {
		return fmt.Errorf("path has no steps")
	}
	steps := strings.Split(path, "/")
	if len(steps) > 16 {
		return fmt.Errorf("path has more than 16 steps")
	}
	predicates := 0
	for _, step := range steps {
		if step == ".." {
			if !allowDescend {
				return fmt.Errorf("path uses ..")
			}
			continue
		}
		if step == "*" {
			continue
		}
		if step == "text()" {
			return fmt.Errorf("path ends at text() before its last step")
		}
		if strings.HasPrefix(step, "@") {
			return fmt.Errorf("path has an attribute in a selection step")
		}
		name := step
		if i := strings.IndexByte(step, '['); i >= 0 {
			name = step[:i]
			rest := step[i:]
			for len(rest) > 0 {
				if rest[0] != '[' {
					return fmt.Errorf("path step %q is malformed", step)
				}
				end := strings.IndexByte(rest, ']')
				if end < 0 {
					return fmt.Errorf("path step %q is malformed", step)
				}
				pred := rest[1:end]
				if !xmlPredPattern.MatchString(pred) {
					return fmt.Errorf("path predicate %q is not supported", pred)
				}
				predicates++
				if predicates > 4 {
					return fmt.Errorf("path has more than four predicates")
				}
				rest = rest[end+1:]
			}
		}
		if name != "*" && !xmlNamePattern.MatchString(name) {
			return fmt.Errorf("path step %q is not an XML name", name)
		}
	}
	return nil
}

// checkJSONPointer validates the bounded RFC 6901 pointer subset.
func checkJSONPointer(path string, absolute bool) error {
	if path == "" {
		if absolute {
			return fmt.Errorf("pointer is empty")
		}
		return nil
	}
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("pointer %q does not start with /", path)
	}
	steps := strings.Split(path[1:], "/")
	if len(steps) > 16 {
		return fmt.Errorf("pointer has more than 16 steps")
	}
	for _, step := range steps {
		if step == "" {
			return fmt.Errorf("pointer %q has an empty step", path)
		}
		if strings.Contains(step, "~") {
			for i := 0; i < len(step); i++ {
				if step[i] == '~' && (i+1 == len(step) || (step[i+1] != '0' && step[i+1] != '1')) {
					return fmt.Errorf("pointer %q has an invalid ~ escape", path)
				}
			}
		}
	}
	return nil
}
