// A small streaming XML reader for the XML that .nessus scans use.

package nessus

import (
	"bytes"
	"fmt"
	"io"
)

type eventKind int

const (
	eventStart eventKind = iota
	eventEnd
	eventText
	eventCData
	eventRef
	eventEOF
)

type event struct {
	kind  eventKind
	name  string // an element name, or an entity reference's name
	attrs []byte // raw bytes after the name, for a start tag
	text  []byte // decoded text, or raw CDATA
}

type xmlReader struct {
	in           *input
	stack        []string
	pendingEnd   bool
	pendingName  string
	replacedRefs uint64
}

func newXMLReader(src io.Reader) *xmlReader {
	return &xmlReader{in: newInput(src)}
}

func (x *xmlReader) next() (event, error) {
	if x.pendingEnd {
		x.pendingEnd = false
		x.stack = x.stack[:len(x.stack)-1]
		return event{kind: eventEnd, name: x.pendingName}, nil
	}
	for {
		if x.in.atEOF() {
			return event{kind: eventEOF}, nil
		}
		if !x.in.ensure(1) {
			if x.in.readErr != nil {
				return event{}, x.broken(x.in.readErr)
			}
			return event{kind: eventEOF}, nil
		}
		c := x.in.buf[x.in.pos]
		if c != '<' {
			data, ref := x.readText()
			if len(data) > 0 {
				return event{kind: eventText, text: data}, nil
			}
			if !ref {
				continue
			}
			name, err := x.readRefName()
			if err != nil {
				return event{}, err
			}
			return event{kind: eventRef, name: name}, nil
		}
		switch {
		case x.hasPrefix("<!--"):
			if _, err := x.skipThrough("-->"); err != nil {
				return event{}, x.broken(err)
			}
		case x.hasPrefix("<?"):
			if _, err := x.skipThrough("?>"); err != nil {
				return event{}, x.broken(err)
			}
		case x.hasPrefix("<![CDATA["):
			x.in.advance(len("<![CDATA["))
			data, err := x.readUntil([]byte("]]>"))
			if err != nil {
				return event{}, x.broken(fmt.Errorf("syntax error: CDATA not closed: `]]>` not found before end of input"))
			}
			return event{kind: eventCData, text: data}, nil
		case x.hasPrefix("<!"):
			return event{}, x.doctypeError()
		case x.hasPrefix("</"):
			return x.readEnd()
		default:
			return x.readStart()
		}
	}
}

func (x *xmlReader) broken(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := err.(*xmlError); ok {
		return err
	}
	return &xmlError{msg: "broken XML: " + err.Error()}
}

type xmlError struct{ msg string }

func (e *xmlError) Error() string { return e.msg }

func (x *xmlReader) hasPrefix(p string) bool {
	if !x.in.ensure(len(p)) {
		return false
	}
	return bytes.HasPrefix(x.in.buf[x.in.pos:], []byte(p))
}

// readUntil consumes through delim and returns the bytes before it.
func (x *xmlReader) readUntil(delim []byte) ([]byte, error) {
	var out []byte
	for {
		b := x.in.buf[x.in.pos:]
		if i := bytes.Index(b, delim); i >= 0 {
			out = append(out, b[:i]...)
			x.in.advance(i + len(delim))
			return out, nil
		}
		if x.in.eof {
			out = append(out, b...)
			x.in.advance(len(b))
			return out, io.ErrUnexpectedEOF
		}
		keep := len(delim) - 1
		if len(b) > keep {
			n := len(b) - keep
			out = append(out, b[:n]...)
			x.in.advance(n)
		}
		if err := x.in.fill(); err != nil && x.in.eof {
			// The next loop flushes what is left and reports the end.
		}
	}
}

func (x *xmlReader) skipThrough(delim string) ([]byte, error) {
	return x.readUntil([]byte(delim))
}

func (x *xmlReader) doctypeError() error {
	x.in.advance(2) // <!
	var content []byte
	depth, quote := 0, byte(0)
	for {
		if !x.in.ensure(1) {
			return x.broken(fmt.Errorf("syntax error: DOCTYPE not closed: `>` not found before end of input"))
		}
		c := x.in.buf[x.in.pos]
		x.in.advance(1)
		content = append(content, c)
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case '>':
			if depth == 0 {
				if bytes.Contains(content, []byte("<!ENTITY")) {
					return &xmlError{msg: "refusing an ENTITY declaration (a DTD in a scan is never needed)"}
				}
				return &xmlError{msg: "refusing a DOCTYPE (a DTD in a scan is never needed)"}
			}
		}
	}
}

func (x *xmlReader) readEnd() (event, error) {
	x.in.advance(2) // </
	var name []byte
	for {
		if !x.in.ensure(1) {
			return event{}, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
		}
		c := x.in.buf[x.in.pos]
		if c == '>' {
			x.in.advance(1)
			break
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			// Only whitespace may follow the name.
			x.in.advance(1)
			for {
				if !x.in.ensure(1) {
					return event{}, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
				}
				c = x.in.buf[x.in.pos]
				x.in.advance(1)
				if c == '>' {
					goto done
				}
				if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
					return event{}, x.broken(fmt.Errorf("ill-formed document: unexpected content in an end tag"))
				}
			}
		}
		name = append(name, c)
		x.in.advance(1)
	}
done:
	want := ""
	if len(x.stack) > 0 {
		want = x.stack[len(x.stack)-1]
	}
	if want == "" {
		return event{}, x.broken(fmt.Errorf("ill-formed document: closing tag `</%s>` with no open element", string(name)))
	}
	if want != string(name) {
		return event{}, x.broken(fmt.Errorf("ill-formed document: expected `</%s>`, but `</%s>` was found", want, string(name)))
	}
	x.stack = x.stack[:len(x.stack)-1]
	return event{kind: eventEnd, name: string(name)}, nil
}

func (x *xmlReader) readStart() (event, error) {
	x.in.advance(1) // <
	var name []byte
	for {
		if !x.in.ensure(1) {
			return event{}, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
		}
		c := x.in.buf[x.in.pos]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '/' || c == '>' {
			break
		}
		name = append(name, c)
		x.in.advance(1)
	}
	if len(name) == 0 {
		return event{}, x.broken(fmt.Errorf("syntax error: a tag with no name"))
	}
	var attrs []byte
	quote := byte(0)
	for {
		if !x.in.ensure(1) {
			return event{}, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
		}
		c := x.in.buf[x.in.pos]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
			attrs = append(attrs, c)
		case c == '"' || c == '\'':
			quote = c
			attrs = append(attrs, c)
		case c == '>':
			x.in.advance(1)
			goto done
		default:
			attrs = append(attrs, c)
		}
		x.in.advance(1)
	}
done:
	selfClosing := false
	for len(attrs) > 0 && (attrs[len(attrs)-1] == ' ' || attrs[len(attrs)-1] == '\t' || attrs[len(attrs)-1] == '\r' || attrs[len(attrs)-1] == '\n') {
		attrs = attrs[:len(attrs)-1]
	}
	if len(attrs) > 0 && attrs[len(attrs)-1] == '/' {
		selfClosing = true
		attrs = attrs[:len(attrs)-1]
	}
	nameStr := string(name)
	x.stack = append(x.stack, nameStr)
	if selfClosing {
		x.pendingEnd = true
		x.pendingName = nameStr
	}
	return event{kind: eventStart, name: nameStr, attrs: attrs}, nil
}

// readText reads a run of character data with XML 1.0 line-end
// normalization. It stops at '<' or at a reference, reporting which.
func (x *xmlReader) readText() (data []byte, atRef bool) {
	var out []byte
	for {
		if len(x.in.buf) == x.in.pos {
			if x.in.eof {
				return out, false
			}
			if err := x.in.fill(); err != nil && x.in.eof && x.in.readErr != nil {
				return out, false
			}
			continue
		}
		b := x.in.buf[x.in.pos:]
		i := 0
		for i < len(b) && b[i] != '<' && b[i] != '&' {
			i++
		}
		if i > 0 {
			out = appendXMLText(out, b[:i])
			x.in.advance(i)
			continue
		}
		if b[0] == '<' {
			return out, false
		}
		return out, true
	}
}

// appendXMLText normalizes \r\n and lone \r to \n.
func appendXMLText(dst, seg []byte) []byte {
	for i := 0; i < len(seg); i++ {
		if seg[i] != '\r' {
			dst = append(dst, seg[i])
			continue
		}
		dst = append(dst, '\n')
		if i+1 < len(seg) && seg[i+1] == '\n' {
			i++
		}
	}
	return dst
}

// readRefName reads the name between & and ;. Resolution is the parser's,
// because skipped elements must not resolve (or reject) their references.
func (x *xmlReader) readRefName() (string, error) {
	x.in.advance(1) // &
	var name []byte
	for {
		if !x.in.ensure(1) {
			return "", x.broken(fmt.Errorf("syntax error: unclosed entity reference"))
		}
		c := x.in.buf[x.in.pos]
		if c == ';' {
			x.in.advance(1)
			return string(name), nil
		}
		if c == '<' || len(name) >= 256 {
			return "", x.broken(fmt.Errorf("syntax error: unclosed entity reference"))
		}
		name = append(name, c)
		x.in.advance(1)
	}
}
