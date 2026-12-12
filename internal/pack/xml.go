package pack

import (
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/astr4liteEx/scanparse/internal/diag"
)

const (
	maxXMLDepth  = 128
	maxXMLAttrs  = 256
	maxXMLText   = 1 << 20
	maxXMLName   = 256
	maxChildText = 1 << 20
)

type xnode struct {
	Name     string
	Attrs    map[string]string
	Text     string
	Children []*xnode
	Parent   *xnode
}

type xframe struct {
	name     string
	position int
	attrs    map[string]string
	children []*xnode
	text     strings.Builder
	parent   *xframe
	counts   map[string]int
}

func (f *xframe) shallow() *xnode {
	n := &xnode{Name: f.name, Attrs: f.attrs, Text: f.text.String(), Children: append([]*xnode{}, f.children...)}
	n.Parent = shallowChain(f.parent)
	return n
}

func shallowChain(f *xframe) *xnode {
	if f == nil {
		return nil
	}
	return f.shallow()
}

// runXML streams an XML document, capturing one selected element at a time.
func (p *Pack) runXML(w io.Writer, path string, src io.Reader, rules []Rule, d *diag.Diag) {
	dec := xml.NewDecoder(src)
	dec.Strict = true
	var stack []*xframe
	line := 1
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			d.Error(diag.Line(path, uint64(line)), "XML: "+err.Error())
			return
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(t.Name.Local) > maxXMLName {
				d.Error(diag.Line(path, uint64(line)), "XML element name is longer than 256 bytes")
				return
			}
			if len(t.Attr) > maxXMLAttrs {
				d.Error(diag.Line(path, uint64(line)), "XML element has more than 256 attributes")
				return
			}
			attrs := make(map[string]string, len(t.Attr))
			for _, a := range t.Attr {
				if len(a.Name.Local) > maxXMLName {
					d.Error(diag.Line(path, uint64(line)), "XML attribute name is longer than 256 bytes")
					return
				}
				attrs[a.Name.Local] = a.Value
			}
			var parent *xframe
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
				if parent.counts == nil {
					parent.counts = map[string]int{}
				}
				parent.counts[t.Name.Local]++
			}
			names := make([]string, 0, len(stack)+1)
			positions := make([]int, 0, len(stack)+1)
			for _, f := range stack {
				names = append(names, f.name)
				positions = append(positions, f.position)
			}
			names = append(names, t.Name.Local)
			position := 1
			if parent != nil {
				position = parent.counts[t.Name.Local]
			}
			positions = append(positions, position)
			var matched []int
			for i := range rules {
				if rules[i].Parent != "" {
					continue
				}
				if xmlPathMatches(names, positions, attrs, rules[i].Foreach) {
					matched = append(matched, i)
				}
			}
			if len(matched) > 0 {
				start := xml.StartElement{Name: t.Name, Attr: t.Attr}
				node, err := readXMLSubtree(dec, start, shallowChain(parent), 1, &line)
				if err != nil {
					d.Error(diag.Line(path, uint64(line)), "XML: "+err.Error())
					return
				}
				if parent != nil {
					parent.children = append(parent.children, node)
				}
				for _, index := range matched {
					scopes := map[string]map[string]any{}
					p.emitXMLRule(w, path, rules, index, node, scopes, d, line)
				}
				continue
			}
			if len(stack) >= maxXMLDepth {
				d.Error(diag.Line(path, uint64(line)), "XML nests deeper than 128 elements")
				return
			}
			stack = append(stack, &xframe{name: t.Name.Local, position: position, attrs: attrs, parent: parent})
		case xml.EndElement:
			if len(stack) == 0 {
				d.Error(diag.Line(path, uint64(line)), "XML has an unexpected end element")
				return
			}
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			n := f.shallow()
			if f.parent != nil {
				f.parent.children = append(f.parent.children, n)
			}
		case xml.CharData:
			if len(stack) > 0 {
				f := stack[len(stack)-1]
				if f.text.Len()+len(t) > maxChildText {
					d.Error(diag.Line(path, uint64(line)), "XML element text is longer than 1 MiB")
					return
				}
				f.text.Write(t)
			}
			line += strings.Count(string(t), "\n")
		case xml.Directive:
			dir := strings.TrimSpace(string(t))
			if strings.HasPrefix(dir, "DOCTYPE") || strings.HasPrefix(dir, "ENTITY") {
				d.Error(diag.Line(path, uint64(line)), "XML DTDs and custom entities are not allowed in a pack input")
				return
			}
		}
	}
}

func readXMLSubtree(dec *xml.Decoder, start xml.StartElement, parent *xnode, depth int, line *int) (*xnode, error) {
	if depth > maxXMLDepth {
		return nil, fmt.Errorf("nests deeper than %d elements", maxXMLDepth)
	}
	node := &xnode{Name: start.Name.Local, Attrs: map[string]string{}, Parent: parent}
	for _, a := range start.Attr {
		node.Attrs[a.Name.Local] = a.Value
	}
	if len(start.Attr) > maxXMLAttrs {
		return nil, fmt.Errorf("element has more than %d attributes", maxXMLAttrs)
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			child, err := readXMLSubtree(dec, t, node, depth+1, line)
			if err != nil {
				return nil, err
			}
			node.Children = append(node.Children, child)
		case xml.EndElement:
			if t.Name.Local != start.Name.Local {
				return nil, fmt.Errorf("unexpected end element %q", t.Name.Local)
			}
			return node, nil
		case xml.CharData:
			if len(node.Text)+len(t) > maxXMLText {
				return nil, fmt.Errorf("element text is longer than 1 MiB")
			}
			node.Text += string(t)
			*line += strings.Count(string(t), "\n")
		case xml.Directive:
			dir := strings.TrimSpace(string(t))
			if strings.HasPrefix(dir, "DOCTYPE") || strings.HasPrefix(dir, "ENTITY") {
				return nil, fmt.Errorf("DTDs and custom entities are not allowed in a pack input")
			}
		}
	}
}

// xmlPathMatches matches an absolute rule path against the current element.
func xmlPathMatches(names []string, positions []int, attrs map[string]string, path string) bool {
	steps, err := xmlSteps(path)
	if err != nil || len(steps) != len(names) {
		return false
	}
	for i, step := range steps {
		if step.name != "*" && step.name != names[i] {
			return false
		}
		for _, pred := range step.preds {
			switch {
			case pred.position > 0:
				if pred.position != positions[i] {
					return false
				}
			case pred.attr != "":
				v, ok := attrs[pred.attr]
				if !ok || (pred.hasValue && v != pred.value) {
					return false
				}
			}
		}
	}
	return true
}

type xmlStep struct {
	name  string
	preds []xmlPred
}

type xmlPred struct {
	position int
	attr     string
	hasValue bool
	value    string
}

func xmlSteps(path string) ([]xmlStep, error) {
	path = strings.TrimPrefix(path, "/")
	if path == "" {
		return nil, fmt.Errorf("empty path")
	}
	parts := strings.Split(path, "/")
	steps := make([]xmlStep, len(parts))
	for i, part := range parts {
		step := xmlStep{name: part}
		if at := strings.IndexByte(part, '['); at >= 0 {
			step.name = part[:at]
			rest := part[at:]
			for len(rest) > 0 {
				end := strings.IndexByte(rest, ']')
				if end < 0 {
					return nil, fmt.Errorf("malformed path")
				}
				pred := rest[1:end]
				switch {
				case pred == "":
					return nil, fmt.Errorf("empty predicate")
				case pred[0] == '@':
					name, value, has := strings.Cut(pred[1:], "=")
					if has {
						value = strings.Trim(value, `"'`)
					}
					step.preds = append(step.preds, xmlPred{attr: name, hasValue: has, value: value})
				default:
					n, err := strconv.Atoi(pred)
					if err != nil || n < 1 {
						return nil, fmt.Errorf("bad position predicate")
					}
					step.preds = append(step.preds, xmlPred{position: n})
				}
				rest = rest[end+1:]
			}
		}
		if step.name == "" {
			return nil, fmt.Errorf("empty step")
		}
		steps[i] = step
	}
	return steps, nil
}

func (p *Pack) emitXMLRule(w io.Writer, path string, rules []Rule, index int, node *xnode, scopes map[string]map[string]any, d *diag.Diag, line int) {
	rule := rules[index]
	emitted, ok := p.emitOne(w, path, rule, scopes, func(member string) ([]any, bool) {
		values := xmlValues(node, member)
		return values, len(values) > 0
	}, d, line)
	if !ok {
		return
	}
	if rule.Name != "" {
		scopes[rule.Name] = emitted
	}
	for j := index + 1; j < len(rules); j++ {
		if rules[j].Parent != rule.Name {
			continue
		}
		for _, child := range selectXMLNodes([]*xnode{node}, rules[j].Foreach) {
			p.emitXMLRule(w, path, rules, j, child, scopes, d, line)
		}
	}
}

func xmlValues(node *xnode, path string) []any {
	steps := strings.Split(path, "/")
	final := steps[len(steps)-1]
	base := steps[:len(steps)-1]
	switch {
	case final == "text()":
		var out []any
		for _, n := range selectXMLNodes([]*xnode{node}, strings.Join(base, "/")) {
			out = append(out, n.Text)
		}
		return out
	case strings.HasPrefix(final, "@"):
		attr := final[1:]
		var out []any
		for _, n := range selectXMLNodes([]*xnode{node}, strings.Join(base, "/")) {
			if v, ok := n.Attrs[attr]; ok {
				out = append(out, v)
			}
		}
		return out
	default:
		var out []any
		for _, n := range selectXMLNodes([]*xnode{node}, path) {
			out = append(out, n.Text)
		}
		return out
	}
}

func selectXMLNodes(start []*xnode, path string) []*xnode {
	nodes := start
	for _, step := range strings.Split(path, "/") {
		if step == "" {
			continue
		}
		if step == ".." {
			var parents []*xnode
			for _, n := range nodes {
				if n.Parent != nil {
					parents = append(parents, n.Parent)
				}
			}
			nodes = parents
			continue
		}
		name, preds := splitXMLPredicate(step)
		var next []*xnode
		for _, n := range nodes {
			counts := map[string]int{}
			for _, child := range n.Children {
				counts[child.Name]++
				if name != "*" && child.Name != name {
					continue
				}
				ok := true
				for _, pred := range preds {
					switch {
					case pred.position > 0:
						if counts[child.Name] != pred.position {
							ok = false
						}
					case pred.attr != "":
						v, has := child.Attrs[pred.attr]
						if !has || (pred.hasValue && v != pred.value) {
							ok = false
						}
					}
				}
				if ok {
					next = append(next, child)
				}
			}
		}
		nodes = next
	}
	return nodes
}

func splitXMLPredicate(step string) (string, []xmlPred) {
	at := strings.IndexByte(step, '[')
	if at < 0 {
		return step, nil
	}
	name := step[:at]
	rest := step[at:]
	var preds []xmlPred
	for len(rest) > 0 {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			break
		}
		pred := rest[1:end]
		if strings.HasPrefix(pred, "@") {
			attr, value, has := strings.Cut(pred[1:], "=")
			if has {
				value = strings.Trim(value, `"'`)
			}
			preds = append(preds, xmlPred{attr: attr, hasValue: has, value: value})
		} else if n, err := strconv.Atoi(pred); err == nil {
			preds = append(preds, xmlPred{position: n})
		}
		rest = rest[end+1:]
	}
	return name, preds
}
