// The recursive-descent reader over nmap's XML.

package nmap

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/astr4liteEx/scanparse/internal/diag"
)

const rootElement = "nmaprun"

var errStop = errors.New("stop")

// Parse reads one nmap XML scan, calling onHost once for every complete,
// up host. Hosts already reported stay reported when the input is truncated
// or malformed; Parse returns false and leaves an error problem in d. When
// onHost returns false, Parse stops and returns true, as a closed output
// should not be reported as an input problem.
func Parse(src io.Reader, path string, d *diag.Diag, onHost func(*Host) bool) bool {
	in := newReplacingReader(src)
	p := &parser{
		dec:    xml.NewDecoder(in),
		path:   path,
		d:      d,
		onHost: onHost,
	}
	err := p.document()
	ok := true
	if err != nil {
		if !errors.Is(err, errStop) {
			var se *scanError
			if errors.As(err, &se) {
				d.Error(diag.Line(path, se.line), se.msg)
			} else {
				d.Error(diag.Path(path), err.Error())
			}
			ok = false
		}
	}
	if in.replaced > 0 {
		d.Warning(diag.Path(path), fmt.Sprintf("replaced %d invalid UTF-8 sequence(s) with U+FFFD", in.replaced))
	}
	return ok
}

type parser struct {
	dec     *xml.Decoder
	path    string
	d       *diag.Diag
	onHost  func(*Host) bool
	started string
	start   string
	version string
	args    string
	hosts   uint64
}

// scanError is a structural problem at a line.
type scanError struct {
	line uint64
	msg  string
}

func (e *scanError) Error() string { return e.msg }

// errorAt wraps err in a message with the current line.
func (p *parser) errorAt(err error) error {
	line := p.line()
	msg := err.Error()
	if errors.Is(err, io.EOF) {
		msg = "unexpected end of file inside <" + rootElement + ">"
	} else if se, ok := err.(*xml.SyntaxError); ok {
		msg = "broken XML: " + se.Msg
	} else {
		msg = "broken XML: " + msg
	}
	return &scanError{line: line, msg: msg}
}

func (p *parser) fail(line uint64, msg string) error { return &scanError{line: line, msg: msg} }

func (p *parser) line() uint64 {
	line, _ := p.dec.InputPos()
	if line < 1 {
		return 1
	}
	return uint64(line)
}

func (p *parser) document() error {
	for {
		tok, err := p.dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return p.fail(p.line(), "not an nmap scan: no root element")
			}
			return p.errorAt(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local != rootElement {
				return p.fail(p.line(), fmt.Sprintf("not an nmap scan: the root element is <%s>, not <%s>", t.Name.Local, rootElement))
			}
			return p.run(t)
		case xml.Directive:
			if err := p.directive(t); err != nil {
				return err
			}
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return p.fail(p.line(), "not an nmap scan: text before the root element")
			}
		}
	}
}

// directive accepts nmap's fixed doctype and refuses every other DTD. nmap
// always writes <!DOCTYPE nmaprun>; refusing it would refuse real nmap XML.
// An internal subset or entity is still refused (protocol P7.4's intent).
func (p *parser) directive(t xml.Directive) error {
	content := strings.TrimSpace(string(t))
	upper := strings.ToUpper(content)
	if strings.Contains(upper, "ENTITY") {
		return p.fail(p.line(), "refusing an ENTITY declaration (a DTD in a scan is never needed)")
	}
	if strings.Contains(content, "[") {
		return p.fail(p.line(), "refusing a DOCTYPE (a DTD in a scan is never needed)")
	}
	fields := strings.Fields(content)
	if len(fields) == 2 && fields[0] == "DOCTYPE" && fields[1] == rootElement {
		return nil
	}
	return p.fail(p.line(), "refusing a DOCTYPE (a DTD in a scan is never needed)")
}

func (p *parser) run(start xml.StartElement) error {
	p.started = attr(start, "startstr")
	p.start = attr(start, "start")
	p.version = attr(start, "version")
	p.args = attr(start, "args")
	scanStart := epoch(p.start)
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return p.errorAt(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "host":
				h, err := p.host(t, scanStart)
				if err != nil {
					return err
				}
				if h == nil {
					continue
				}
				p.hosts++
				if !p.onHost(h) {
					return errStop
				}
			default:
				if err := p.skip(); err != nil {
					return p.errorAt(err)
				}
			}
		case xml.Directive:
			if err := p.directive(t); err != nil {
				return err
			}
		case xml.EndElement:
			if t.Name.Local != rootElement {
				return p.fail(p.line(), fmt.Sprintf("unexpected </%s>", t.Name.Local))
			}
			if p.hosts == 0 {
				p.d.Warning(diag.Path(p.path), "empty scan: the nmap output has no Hosts")
			}
			return p.afterRoot()
		}
	}
}

func (p *parser) afterRoot() error {
	for {
		tok, err := p.dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return p.errorAt(err)
		}
		switch t := tok.(type) {
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return p.fail(p.line(), "content after the root element")
			}
		case xml.Comment, xml.ProcInst, xml.Directive:
		default:
			return p.fail(p.line(), "content after the root element")
		}
	}
}

func (p *parser) host(start xml.StartElement, scanStart time.Time) (*Host, error) {
	h := &Host{
		Line:    int(p.line()),
		Started: epoch(attr(start, "starttime")),
		Ended:   epoch(attr(start, "endtime")),
	}
	if h.Started.IsZero() {
		h.Started = scanStart
	}
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return nil, p.errorAt(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "status":
				h.State = attr(t, "state")
				if err := p.skip(); err != nil {
					return nil, p.errorAt(err)
				}
			case "address":
				a := Address{Addr: attr(t, "addr"), Type: attr(t, "addrtype"), Vendor: attr(t, "vendor")}
				if a.Type == "ipv4" || a.Type == "ipv6" || a.Type == "mac" {
					h.Addresses = append(h.Addresses, a)
				}
				if err := p.skip(); err != nil {
					return nil, p.errorAt(err)
				}
			case "hostnames":
				if err := p.hostnames(h); err != nil {
					return nil, err
				}
			case "ports":
				if err := p.ports(h); err != nil {
					return nil, err
				}
			case "os":
				if err := p.os(h); err != nil {
					return nil, err
				}
			case "hostscript":
				if err := p.scripts(h); err != nil {
					return nil, err
				}
			case "script":
				s, err := p.script(t)
				if err != nil {
					return nil, err
				}
				if s != nil {
					h.Scripts = append(h.Scripts, *s)
				}
			default:
				if err := p.skip(); err != nil {
					return nil, p.errorAt(err)
				}
			}
		case xml.EndElement:
			if t.Name.Local != "host" {
				return nil, p.fail(p.line(), fmt.Sprintf("unexpected </%s>", t.Name.Local))
			}
			return p.finishHost(h), nil
		}
	}
}

func (p *parser) finishHost(h *Host) *Host {
	if h.State != "" && h.State != "up" {
		return nil
	}
	if h.BestName() == "" {
		p.d.Error(diag.Line(p.path, uint64(h.Line)), "skipping a host: it has no address, name or MAC")
		return nil
	}
	return h
}

func (p *parser) hostnames(h *Host) error {
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return p.errorAt(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local != "hostname" {
				if err := p.skip(); err != nil {
					return p.errorAt(err)
				}
				continue
			}
			name := strings.TrimSpace(attr(t, "name"))
			if name != "" {
				h.Hostnames = append(h.Hostnames, Hostname{Name: name, Type: attr(t, "type")})
			}
			if err := p.skip(); err != nil {
				return p.errorAt(err)
			}
		case xml.EndElement:
			return nil
		}
	}
}

func (p *parser) ports(h *Host) error {
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return p.errorAt(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local != "port" {
				if err := p.skip(); err != nil {
					return p.errorAt(err)
				}
				continue
			}
			port, err := p.port(t)
			if err != nil {
				return err
			}
			if port != nil {
				h.Ports = append(h.Ports, *port)
			}
		case xml.EndElement:
			return nil
		}
	}
}

func (p *parser) port(start xml.StartElement) (*Port, error) {
	line := p.line()
	raw := strings.TrimSpace(attr(start, "portid"))
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || n < 1 || n > 65535 {
		p.d.Error(diag.Line(p.path, line), "skipping a port: portid "+strconv.Quote(raw)+" is not 1-65535")
		if err := p.skip(); err != nil {
			return nil, p.errorAt(err)
		}
		return nil, nil
	}
	port := &Port{Port: uint16(n), Protocol: strings.ToLower(strings.TrimSpace(attr(start, "protocol")))}
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return nil, p.errorAt(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "state":
				port.State = attr(t, "state")
				if err := p.skip(); err != nil {
					return nil, p.errorAt(err)
				}
			case "service":
				s := &Service{
					Name:    attr(t, "name"),
					Product: attr(t, "product"),
					Version: attr(t, "version"),
				}
				port.Service = s
				if err := p.skip(); err != nil {
					return nil, p.errorAt(err)
				}
			case "script":
				s, err := p.script(t)
				if err != nil {
					return nil, err
				}
				if s != nil {
					port.Scripts = append(port.Scripts, *s)
				}
			default:
				if err := p.skip(); err != nil {
					return nil, p.errorAt(err)
				}
			}
		case xml.EndElement:
			if t.Name.Local != "port" {
				return nil, p.fail(p.line(), fmt.Sprintf("unexpected </%s>", t.Name.Local))
			}
			return port, nil
		}
	}
}

func (p *parser) scripts(h *Host) error {
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return p.errorAt(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local != "script" {
				if err := p.skip(); err != nil {
					return p.errorAt(err)
				}
				continue
			}
			s, err := p.script(t)
			if err != nil {
				return err
			}
			if s != nil {
				h.Scripts = append(h.Scripts, *s)
			}
		case xml.EndElement:
			return nil
		}
	}
}

func (p *parser) script(start xml.StartElement) (*Script, error) {
	id := strings.TrimSpace(attr(start, "id"))
	if id == "" {
		p.d.WarningProblem(diag.Line(p.path, p.line()), "skipping a script with no id")
		if err := p.skip(); err != nil {
			return nil, p.errorAt(err)
		}
		return nil, nil
	}
	s := &Script{ID: id, Output: attr(start, "output")}
	if err := p.skip(); err != nil {
		return nil, p.errorAt(err)
	}
	return s, nil
}

func (p *parser) os(h *Host) error {
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return p.errorAt(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local != "osmatch" {
				if err := p.skip(); err != nil {
					return p.errorAt(err)
				}
				continue
			}
			m, err := p.osMatch(t)
			if err != nil {
				return err
			}
			h.OSMatches = append(h.OSMatches, *m)
		case xml.EndElement:
			return nil
		}
	}
}

func (p *parser) osMatch(start xml.StartElement) (*OSMatch, error) {
	m := &OSMatch{Name: strings.TrimSpace(attr(start, "name"))}
	m.Accuracy = accuracy(attr(start, "accuracy"))
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return nil, p.errorAt(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local != "osclass" {
				if err := p.skip(); err != nil {
					return nil, p.errorAt(err)
				}
				continue
			}
			c, err := p.osClass(t)
			if err != nil {
				return nil, err
			}
			m.Classes = append(m.Classes, *c)
		case xml.EndElement:
			return m, nil
		}
	}
}

func (p *parser) osClass(start xml.StartElement) (*OSClass, error) {
	c := &OSClass{
		Type:     attr(start, "type"),
		Vendor:   attr(start, "vendor"),
		OSFamily: strings.TrimSpace(attr(start, "osfamily")),
		OSGen:    strings.TrimSpace(attr(start, "osgen")),
		Accuracy: accuracy(attr(start, "accuracy")),
	}
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return nil, p.errorAt(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local != "cpe" {
				if err := p.skip(); err != nil {
					return nil, p.errorAt(err)
				}
				continue
			}
			text, err := p.text()
			if err != nil {
				return nil, err
			}
			if text = strings.TrimSpace(text); text != "" {
				c.CPEs = append(c.CPEs, text)
			}
		case xml.EndElement:
			return c, nil
		}
	}
}

// text reads the text of the element just started, including CDATA.
func (p *parser) text() (string, error) {
	var b strings.Builder
	depth := 0
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return "", p.errorAt(err)
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.StartElement:
			depth++
		case xml.EndElement:
			if depth == 0 {
				return b.String(), nil
			}
			depth--
		}
	}
}

// skip reads to the end of the element just started.
func (p *parser) skip() error {
	depth := 0
	for {
		tok, err := p.dec.Token()
		if err != nil {
			return err
		}
		switch tok.(type) {
		case xml.StartElement:
			depth++
		case xml.EndElement:
			if depth == 0 {
				return nil
			}
			depth--
		}
	}
}

func attr(start xml.StartElement, name string) string {
	for _, a := range start.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func accuracy(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 || n > 100 {
		return 0
	}
	return n
}
