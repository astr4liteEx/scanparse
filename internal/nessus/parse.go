// The recursive-descent walk over XML events.

package nessus

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/astr4liteEx/scanparse/internal/diag"
)

const rootElement = "NessusClientData_v2"

// Elements whose single value is a newline-joined list.
var splitElements = []string{"cpe", "see_also"}

var errStop = fmt.Errorf("stop")

type parser struct {
	x     *xmlReader
	path  string
	opts  Options
	v     Visitor
	d     *diag.Diag
	hosts uint64
	// The current item outcome; Parse is single-goroutine and an item is
	// consumed before the next begins.
	itemValue     ReportItem
	belowSeverity uint8
}

// Parse reads one scan, calling v as it goes. Messages go to d, tagged with
// path. It returns false when the file was refused or broken off.
func Parse(src io.Reader, path string, opts Options, v Visitor, d *diag.Diag) bool {
	x := newXMLReader(src)
	p := &parser{x: x, path: path, opts: opts, v: v, d: d}
	err := p.document()
	ok := true
	if err != nil {
		if err != errStop {
			p.d.Error(diag.Line(path, x.in.line), err.Error())
			ok = false
		}
	}
	if x.in.replaced > 0 {
		d.Warning(diag.Path(path), fmt.Sprintf("replaced %d invalid UTF-8 sequence(s) with U+FFFD", x.in.replaced))
	}
	if x.replacedRefs > 0 {
		d.Warning(diag.Path(path), fmt.Sprintf("replaced %d character reference(s) to invalid code points with U+FFFD", x.replacedRefs))
	}
	return ok
}

func stop(msg string) error { return &xmlError{msg: msg} }

func (p *parser) next() (event, error) { return p.x.next() }

func (p *parser) document() error {
	for {
		ev, err := p.next()
		if err != nil {
			return err
		}
		switch ev.kind {
		case eventStart:
			if ev.name == "NessusClientData" {
				return stop("this is the Nessus v1 format (NessusClientData), which scanparse doesn't read: export the scan as .nessus (v2)")
			}
			if ev.name != rootElement {
				return stop(fmt.Sprintf("not a Nessus scan: the root element is <%s>, not <%s>", ev.name, rootElement))
			}
			return p.root()
		case eventEOF:
			return stop("not a Nessus scan: no root element")
		case eventText:
			if strings.TrimSpace(string(ev.text)) != "" {
				return stop("not a Nessus scan: text before the root element")
			}
		case eventCData:
			return stop("not a Nessus scan: text before the root element")
		case eventRef:
			return stop("not a Nessus scan: text before the root element")
		}
	}
}

func (p *parser) root() error {
	sawReport := false
	for {
		ev, err := p.next()
		if err != nil {
			return err
		}
		switch ev.kind {
		case eventStart:
			switch ev.name {
			case "Policy":
				if p.opts.ReadPolicy {
					pol, err := p.policy()
					if err != nil {
						return err
					}
					p.v.Policy(pol)
				} else if err := p.skip(); err != nil {
					return err
				}
			case "Report":
				sawReport = true
				name, err := p.attr(ev.attrs, "name")
				if err != nil {
					return err
				}
				p.v.Report(name)
				if err := p.report(); err != nil {
					return err
				}
			default:
				if err := p.skip(); err != nil {
					return err
				}
			}
		case eventEnd:
			goto done
		case eventEOF:
			return stop("unexpected end of file inside <" + rootElement + ">")
		}
	}
done:
	if !sawReport {
		p.d.Warning(diag.Path(p.path), "empty scan: there is no Report, only a policy")
	} else if p.hosts == 0 {
		p.d.Warning(diag.Path(p.path), "empty scan: the Report has no Hosts")
	}
	for {
		ev, err := p.next()
		if err != nil {
			return err
		}
		switch ev.kind {
		case eventEOF:
			return nil
		case eventText:
			if strings.TrimSpace(string(ev.text)) != "" {
				return stop("content after the root element")
			}
		case eventRef:
			return stop("content after the root element")
		default:
			return stop("content after the root element")
		}
	}
}

func (p *parser) policy() (Policy, error) {
	var pol Policy
	for {
		ev, err := p.next()
		if err != nil {
			return pol, err
		}
		switch ev.kind {
		case eventStart:
			switch ev.name {
			case "policyName":
				s, err := p.text()
				if err != nil {
					return pol, err
				}
				name := strings.TrimSpace(s)
				pol.Name = &name
			case "Preferences":
				// Read on: ServerPreferences is a child.
			case "ServerPreferences":
				prefs, err := p.serverPreferences()
				if err != nil {
					return pol, err
				}
				pol.ServerPreferences = prefs
			default:
				if err := p.skip(); err != nil {
					return pol, err
				}
			}
		case eventEnd:
			if ev.name == "Policy" {
				return pol, nil
			}
		case eventEOF:
			return pol, stop("unexpected end of file inside <Policy>")
		}
	}
}

func (p *parser) serverPreferences() ([]Property, error) {
	var prefs []Property
	for {
		ev, err := p.next()
		if err != nil {
			return nil, err
		}
		switch ev.kind {
		case eventStart:
			if ev.name != "preference" {
				if err := p.skip(); err != nil {
					return nil, err
				}
				continue
			}
			name, value, err := p.preference()
			if err != nil {
				return nil, err
			}
			if name != nil {
				v := ""
				if value != nil {
					v = *value
				}
				prefs = append(prefs, Property{Name: *name, Value: v})
			}
		case eventEnd:
			return prefs, nil
		case eventEOF:
			return nil, stop("unexpected end of file inside <ServerPreferences>")
		}
	}
}

func (p *parser) preference() (name, value *string, err error) {
	for {
		ev, err := p.next()
		if err != nil {
			return nil, nil, err
		}
		switch ev.kind {
		case eventStart:
			switch ev.name {
			case "name":
				s, err := p.text()
				if err != nil {
					return nil, nil, err
				}
				n := strings.TrimSpace(s)
				name = &n
			case "value":
				s, err := p.text()
				if err != nil {
					return nil, nil, err
				}
				value = &s
			default:
				if err := p.skip(); err != nil {
					return nil, nil, err
				}
			}
		case eventEnd:
			return name, value, nil
		case eventEOF:
			return nil, nil, stop("unexpected end of file inside <preference>")
		}
	}
}

func (p *parser) report() error {
	for {
		ev, err := p.next()
		if err != nil {
			return err
		}
		switch ev.kind {
		case eventStart:
			if ev.name == "ReportHost" {
				p.hosts++
				name, err := p.attr(ev.attrs, "name")
				if err != nil {
					return err
				}
				hostName := ""
				if name != nil {
					hostName = *name
				}
				if err := p.host(hostName); err != nil {
					return err
				}
				continue
			}
			if err := p.skip(); err != nil {
				return err
			}
		case eventEnd:
			return nil
		case eventEOF:
			return stop("unexpected end of file inside <Report>")
		}
	}
}

func (p *parser) host(name string) error {
	h := Host{Name: name}
	announced := false
	for {
		ev, err := p.next()
		if err != nil {
			return err
		}
		switch ev.kind {
		case eventStart:
			switch ev.name {
			case "HostProperties":
				props, err := p.properties()
				if err != nil {
					return err
				}
				h.Properties = append(h.Properties, props...)
			case "ReportItem":
				if !announced {
					announced = true
					p.v.Host(&h)
				}
				got, err := p.item(ev.attrs)
				if err != nil {
					return err
				}
				switch got {
				case itemGot:
					it := p.itemValue
					p.v.Item(&h, it)
					if p.v.Stop() {
						return errStop
					}
				case itemBelow:
					p.v.Below(&h, p.belowSeverity)
				}
			default:
				if err := p.skip(); err != nil {
					return err
				}
			}
		case eventEnd:
			if !announced {
				p.v.Host(&h)
			}
			p.v.HostEnd(&h)
			return nil
		case eventEOF:
			return stop("unexpected end of file inside <ReportHost>")
		}
	}
}

func (p *parser) properties() ([]Property, error) {
	var props []Property
	for {
		ev, err := p.next()
		if err != nil {
			return nil, err
		}
		switch ev.kind {
		case eventStart:
			if ev.name != "tag" {
				if err := p.skip(); err != nil {
					return nil, err
				}
				continue
			}
			name, err := p.attr(ev.attrs, "name")
			if err != nil {
				return nil, err
			}
			value, err := p.text()
			if err != nil {
				return nil, err
			}
			n := ""
			if name != nil {
				n = *name
			}
			props = append(props, Property{Name: n, Value: value})
		case eventEnd:
			return props, nil
		case eventEOF:
			return nil, stop("unexpected end of file inside <HostProperties>")
		}
	}
}

type itemResult int

const (
	itemInvalid itemResult = iota
	itemBelow
	itemGot
)

func (p *parser) item(attrs []byte) (itemResult, error) {
	it := ReportItem{}
	if err := p.itemAttrs(attrs, &it); err != nil {
		p.d.Error(diag.Line(p.path, p.x.in.line), "skipping a Result: "+err.Error())
		if err := p.skip(); err != nil {
			return itemInvalid, err
		}
		return itemInvalid, nil
	}
	if p.opts.below(it.Severity) {
		if err := p.skip(); err != nil {
			return itemInvalid, err
		}
		p.belowSeverity = it.Severity
		return itemBelow, nil
	}
	p.itemValue = it
	for {
		ev, err := p.next()
		if err != nil {
			return itemInvalid, err
		}
		switch ev.kind {
		case eventStart:
			name := ev.name
			if name == "plugin_output" && !p.opts.Output {
				// An opt-out field is skipped without building its text, so a
				// large output does not count against the flat-memory bound.
				// The same well-formedness and reference checks still run.
				if err := p.discardText(); err != nil {
					return itemInvalid, err
				}
				continue
			}
			value, err := p.text()
			if err != nil {
				return itemInvalid, err
			}
			if name == "plugin_output" {
				v := value
				p.itemValue.PluginOutput = &v
				continue
			}
			var values []string
			if isSplit(name) {
				for _, part := range strings.Split(value, "\n") {
					if part = strings.TrimSpace(part); part != "" {
						values = append(values, part)
					}
				}
			} else {
				values = []string{strings.TrimSpace(value)}
			}
			found := false
			for i := range p.itemValue.Elements {
				if p.itemValue.Elements[i].Name == name {
					p.itemValue.Elements[i].Values = append(p.itemValue.Elements[i].Values, values...)
					found = true
					break
				}
			}
			if !found {
				p.itemValue.Elements = append(p.itemValue.Elements, Element{Name: name, Values: values})
			}
		case eventEnd:
			return itemGot, nil
		case eventEOF:
			return itemInvalid, stop("unexpected end of file inside <ReportItem>")
		}
	}
}

func isSplit(name string) bool {
	for _, s := range splitElements {
		if s == name {
			return true
		}
	}
	return false
}

func (p *parser) itemAttrs(attrs []byte, it *ReportItem) error {
	seen := [7]bool{}
	names := [7]string{"port", "protocol", "svc_name", "severity", "pluginID", "pluginName", "pluginFamily"}
	err := forEachAttr(attrs, func(key string, raw []byte) error {
		value, err := unescapeRaw(raw, &p.x.replacedRefs)
		if err != nil {
			return err
		}
		slot := -1
		for i, name := range names {
			if name == key {
				slot = i
				break
			}
		}
		if slot < 0 {
			return nil
		}
		seen[slot] = true
		switch slot {
		case 0:
			n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 16)
			if err != nil {
				return fmt.Errorf("port %q is not 0-65535", value)
			}
			it.Port = uint16(n)
		case 1:
			it.Protocol = value
		case 2:
			it.SvcName = value
		case 3:
			n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 8)
			if err != nil || n > 4 {
				return fmt.Errorf("severity %q is not 0-4", value)
			}
			it.Severity = uint8(n)
		case 4:
			n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
			if err != nil {
				return fmt.Errorf("pluginID %q is not a number", value)
			}
			it.PluginID = n
		case 5:
			it.PluginName = value
		default:
			it.PluginFamily = value
		}
		return nil
	})
	if err != nil {
		if fe, ok := err.(*attrFormatError); ok {
			return fmt.Errorf("bad attribute: %s", fe.msg)
		}
		return err
	}
	for i, ok := range seen {
		if !ok {
			return fmt.Errorf("it has no %s attribute", names[i])
		}
	}
	return nil
}

func (p *parser) attr(attrs []byte, name string) (*string, error) {
	var found *string
	err := forEachAttr(attrs, func(key string, raw []byte) error {
		if found != nil || key != name {
			return nil
		}
		value, err := unescapeRaw(raw, &p.x.replacedRefs)
		if err != nil {
			return err
		}
		found = &value
		return nil
	})
	if err != nil {
		if fe, ok := err.(*attrFormatError); ok {
			return nil, p.x.broken(fmt.Errorf("bad attribute: %s", fe.msg))
		}
		return nil, &xmlError{msg: err.Error()}
	}
	return found, nil
}

type attrFormatError struct{ msg string }

func (e *attrFormatError) Error() string { return e.msg }

func forEachAttr(attrs []byte, f func(key string, value []byte) error) error {
	a := attrs
	for {
		a = bytes.TrimLeft(a, " \t\r\n")
		if len(a) == 0 {
			return nil
		}
		i := bytes.IndexByte(a, '=')
		if i < 0 {
			return &attrFormatError{msg: "malformed attribute"}
		}
		key := strings.TrimSpace(string(a[:i]))
		a = bytes.TrimLeft(a[i+1:], " \t\r\n")
		if key == "" || len(a) == 0 || (a[0] != '"' && a[0] != '\'') {
			return &attrFormatError{msg: "malformed attribute"}
		}
		q := a[0]
		j := bytes.IndexByte(a[1:], q)
		if j < 0 {
			return &attrFormatError{msg: "malformed attribute"}
		}
		value := a[1 : 1+j]
		if err := f(key, value); err != nil {
			return err
		}
		a = a[j+2:]
	}
}

// text is the text of the element just started, up to its end: text, CDATA
// and references concatenated; nested elements contribute their text.
func (p *parser) text() (string, error) { return p.readText(true) }

// discardText consumes the element just started with the same checks as text
// but keeps no bytes, for an opt-out plugin_output.
func (p *parser) discardText() error {
	_, err := p.readText(false)
	return err
}

func (p *parser) readText(keep bool) (string, error) {
	var b strings.Builder
	depth := uint32(0)
	for {
		ev, err := p.next()
		if err != nil {
			return "", err
		}
		switch ev.kind {
		case eventText:
			if keep {
				b.Write(ev.text)
			}
		case eventCData:
			if keep {
				b.Write(ev.text)
			}
		case eventRef:
			r, how := resolveRef(ev.name)
			switch how {
			case resolvedChar:
				if keep {
					b.WriteRune(r)
				}
			case resolvedReplaced:
				p.x.replacedRefs++
				if keep {
					b.WriteRune('\uFFFD')
				}
			default:
				return "", stop(fmt.Sprintf("unknown entity &%s;: only the five predefined entities and numeric references exist without a DTD", ev.name))
			}
		case eventStart:
			depth++
		case eventEnd:
			if depth == 0 {
				return b.String(), nil
			}
			depth--
		case eventEOF:
			return "", stop("unexpected end of file inside an element")
		}
	}
}

// skip reads to the end of the element just started without keeping it.
func (p *parser) skip() error {
	return p.x.skipElement()
}
