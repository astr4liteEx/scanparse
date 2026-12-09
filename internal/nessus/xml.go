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
	names        map[string]string // interned element names
	attrs        []byte            // reused by readStart
}

func newXMLReader(src io.Reader) *xmlReader {
	return &xmlReader{in: newInput(src)}
}

func (x *xmlReader) intern(name []byte) string {
	if s, ok := x.names[string(name)]; ok {
		return s
	}
	if x.names == nil {
		x.names = make(map[string]string, 64)
	}
	s := string(name)
	if len(x.names) < 4096 {
		x.names[s] = s
	}
	return s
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
		// One look at the byte after '<' picks the common path; only the
		// less common forms need a prefix check.
		if x.in.ensure(2) {
			switch x.in.buf[x.in.pos+1] {
			case '!':
				switch {
				case x.hasPrefix("<!--"):
					if _, err := x.skipThrough("-->"); err != nil {
						return event{}, x.broken(err)
					}
					continue
				case x.hasPrefix("<![CDATA["):
					x.in.advance(len("<![CDATA["))
					data, err := x.readUntil([]byte("]]>"))
					if err != nil {
						return event{}, x.broken(fmt.Errorf("syntax error: CDATA not closed: `]]>` not found before end of input"))
					}
					return event{kind: eventCData, text: data}, nil
				default:
					return event{}, x.doctypeError()
				}
			case '?':
				if _, err := x.skipThrough("?>"); err != nil {
					return event{}, x.broken(err)
				}
				continue
			case '/':
				return x.readEnd()
			}
		}
		return x.readStart()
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

// indexStartName finds the first byte that ends a start-tag name.
func indexStartName(b []byte) int {
	for i, c := range b {
		switch c {
		case ' ', '\t', '\r', '\n', '/', '>':
			return i
		}
	}
	return -1
}

// indexEndName finds the first byte that ends an end-tag name.
func indexEndName(b []byte) int {
	for i, c := range b {
		switch c {
		case ' ', '\t', '\r', '\n', '>':
			return i
		}
	}
	return -1
}

// indexAttrStop finds the first byte that matters while reading a tag's
// attributes: a quote, a space or the closing '>'.
func indexAttrStop(b []byte) int {
	for i, c := range b {
		switch c {
		case '"', '\'', ' ', '\t', '\r', '\n', '>':
			return i
		}
	}
	return -1
}

// skipElement consumes the element just started, and everything in it, without
// building events. It is the fast path for Policy, for Results below
// --min-severity and for unknown elements: same well-formedness checks and
// messages as walking them with next, but no names kept, no text decoded and
// no attributes stored.
func (x *xmlReader) skipElement() error {
	if x.pendingEnd {
		x.pendingEnd = false
		x.stack = x.stack[:len(x.stack)-1]
		return nil
	}
	var names [][]byte
	depth := 0
	for {
		if x.in.atEOF() {
			return stop("unexpected end of file")
		}
		if !x.in.ensure(1) {
			if x.in.readErr != nil {
				return x.broken(x.in.readErr)
			}
			return stop("unexpected end of file")
		}
		if x.in.buf[x.in.pos] != '<' {
			if err := x.skipText(); err != nil {
				return err
			}
			continue
		}
		if x.in.ensure(2) {
			switch x.in.buf[x.in.pos+1] {
			case '!':
				switch {
				case x.hasPrefix("<!--"):
					if _, err := x.skipThrough("-->"); err != nil {
						return x.broken(err)
					}
					continue
				case x.hasPrefix("<![CDATA["):
					x.in.advance(len("<![CDATA["))
					if _, err := x.readUntil([]byte("]]>")); err != nil {
						return x.broken(fmt.Errorf("syntax error: CDATA not closed: `]]>` not found before end of input"))
					}
					continue
				default:
					return x.doctypeError()
				}
			case '?':
				if _, err := x.skipThrough("?>"); err != nil {
					return x.broken(err)
				}
				continue
			case '/':
				name, err := x.scanEnd()
				if err != nil {
					return err
				}
				if depth == 0 {
					want := ""
					if len(x.stack) > 0 {
						want = x.stack[len(x.stack)-1]
					}
					if want == "" {
						return x.broken(fmt.Errorf("ill-formed document: closing tag `</%s>` with no open element", string(name)))
					}
					if !equalString(name, want) {
						return x.broken(fmt.Errorf("ill-formed document: expected `</%s>`, but `</%s>` was found", want, string(name)))
					}
					x.stack = x.stack[:len(x.stack)-1]
					return nil
				}
				want := names[depth-1]
				if !bytes.Equal(name, want) {
					return x.broken(fmt.Errorf("ill-formed document: expected `</%s>`, but `</%s>` was found", want, string(name)))
				}
				depth--
				continue
			}
		}
		name, selfClosing, err := x.scanStart()
		if err != nil {
			return err
		}
		if selfClosing {
			continue
		}
		if depth == len(names) {
			names = append(names, nil)
		}
		names[depth] = append(names[depth][:0], name...)
		depth++
	}
}

// skipText moves to the next '<', checking the syntax of entity references
// (their names are not resolved in a skipped element).
func (x *xmlReader) skipText() error {
	for {
		if len(x.in.buf) == x.in.pos {
			if x.in.eof {
				return nil
			}
			if err := x.in.fill(); err != nil && x.in.eof && x.in.readErr != nil {
				return x.broken(x.in.readErr)
			}
			continue
		}
		b := x.in.buf[x.in.pos:]
		i := bytes.IndexByte(b, '<')
		if i < 0 {
			i = len(b)
		}
		if j := bytes.IndexByte(b[:i], '&'); j >= 0 {
			x.in.advance(j)
			if err := x.skipRef(); err != nil {
				return err
			}
			continue
		}
		x.in.advance(i)
		if i < len(b) {
			return nil
		}
	}
}

// skipRef consumes an entity reference, checking only that it ends.
func (x *xmlReader) skipRef() error {
	x.in.advance(1) // &
	n := 0
	for {
		b := x.in.buf[x.in.pos:]
		i := bytes.IndexAny(b, ";<")
		if i < 0 {
			if n+len(b) > 256 {
				return x.broken(fmt.Errorf("syntax error: unclosed entity reference"))
			}
			n += len(b)
			x.in.advance(len(b))
			if !x.in.ensure(1) {
				return x.broken(fmt.Errorf("syntax error: unclosed entity reference"))
			}
			continue
		}
		if b[i] == '<' {
			return x.broken(fmt.Errorf("syntax error: unclosed entity reference"))
		}
		if n+i > 256 {
			return x.broken(fmt.Errorf("syntax error: unclosed entity reference"))
		}
		x.in.advance(i + 1)
		return nil
	}
}

// scanStart reads a start tag without keeping its attributes: the element
// name (valid until the next fill) and whether it closes itself.
func (x *xmlReader) scanStart() (name []byte, selfClosing bool, err error) {
	x.in.advance(1) // <
	owned := false
	for {
		b := x.in.buf[x.in.pos:]
		i := indexStartName(b)
		if i < 0 {
			name = append(name, b...)
			owned = true
			x.in.advance(len(b))
			if !x.in.ensure(1) {
				return nil, false, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
			}
			continue
		}
		if name == nil {
			name = b[:i:i]
		} else {
			name = append(name, b[:i]...)
		}
		x.in.advance(i)
		break
	}
	if len(name) == 0 {
		return nil, false, x.broken(fmt.Errorf("syntax error: a tag with no name"))
	}
	last := byte(0)
	quote := byte(0)
	for {
		b := x.in.buf[x.in.pos:]
		if len(b) == 0 {
			if !owned {
				name = append([]byte(nil), name...)
				owned = true
			}
			if !x.in.ensure(1) {
				return nil, false, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
			}
			continue
		}
		if quote != 0 {
			i := bytes.IndexByte(b, quote)
			if i < 0 {
				if !owned {
					name = append([]byte(nil), name...)
					owned = true
				}
				lastByte(b, &last)
				x.in.advance(len(b))
				if !x.in.ensure(1) {
					return nil, false, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
				}
				continue
			}
			lastByte(b[:i+1], &last)
			x.in.advance(i + 1)
			quote = 0
			continue
		}
		i := indexAttrStop(b)
		if i < 0 {
			if !owned {
				name = append([]byte(nil), name...)
				owned = true
			}
			lastByte(b, &last)
			x.in.advance(len(b))
			if !x.in.ensure(1) {
				return nil, false, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
			}
			continue
		}
		if b[i] == '>' {
			lastByte(b[:i], &last)
			x.in.advance(i + 1)
			break
		}
		lastByte(b[:i+1], &last)
		x.in.advance(i + 1)
		if b[i] == '"' || b[i] == '\'' {
			quote = b[i]
		}
	}
	return name, last == '/', nil
}

func lastByte(b []byte, last *byte) {
	for _, c := range b {
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			*last = c
		}
	}
}

// scanEnd reads an end tag without interning its name.
func (x *xmlReader) scanEnd() ([]byte, error) {
	x.in.advance(2) // </
	var name []byte
	for {
		b := x.in.buf[x.in.pos:]
		i := indexEndName(b)
		if i < 0 {
			name = append(name, b...)
			x.in.advance(len(b))
			if !x.in.ensure(1) {
				return nil, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
			}
			continue
		}
		if name == nil {
			name = b[:i:i]
		} else {
			name = append(name, b[:i]...)
		}
		x.in.advance(i)
		if b[i] == '>' {
			x.in.advance(1)
			return name, nil
		}
		// Only whitespace may follow the name.
		if name != nil {
			name = append([]byte(nil), name...)
		}
		x.in.advance(1)
		for {
			if !x.in.ensure(1) {
				return nil, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
			}
			c := x.in.buf[x.in.pos]
			x.in.advance(1)
			if c == '>' {
				return name, nil
			}
			if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
				return nil, x.broken(fmt.Errorf("ill-formed document: unexpected content in an end tag"))
			}
		}
	}
}

func (x *xmlReader) readEnd() (event, error) {
	x.in.advance(2) // </
	var name []byte
	for {
		b := x.in.buf[x.in.pos:]
		i := indexEndName(b)
		if i < 0 {
			name = append(name, b...)
			x.in.advance(len(b))
			if !x.in.ensure(1) {
				return event{}, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
			}
			continue
		}
		if name == nil {
			name = b[:i:i]
		} else {
			name = append(name, b[:i]...)
		}
		x.in.advance(i)
		if b[i] == '>' {
			x.in.advance(1)
			break
		}
		// Only whitespace may follow the name.
		if name != nil {
			name = append([]byte(nil), name...)
		}
		x.in.advance(1)
		for {
			if !x.in.ensure(1) {
				return event{}, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
			}
			c := x.in.buf[x.in.pos]
			x.in.advance(1)
			if c == '>' {
				goto done
			}
			if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
				return event{}, x.broken(fmt.Errorf("ill-formed document: unexpected content in an end tag"))
			}
		}
	}
done:
	want := ""
	if len(x.stack) > 0 {
		want = x.stack[len(x.stack)-1]
	}
	if want == "" {
		return event{}, x.broken(fmt.Errorf("ill-formed document: closing tag `</%s>` with no open element", string(name)))
	}
	if len(name) != len(want) || !equalString(name, want) {
		return event{}, x.broken(fmt.Errorf("ill-formed document: expected `</%s>`, but `</%s>` was found", want, string(name)))
	}
	x.stack = x.stack[:len(x.stack)-1]
	return event{kind: eventEnd, name: want}, nil
}

// equalString reports whether b is s without allocating.
func equalString(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := range b {
		if b[i] != s[i] {
			return false
		}
	}
	return true
}

func (x *xmlReader) readStart() (event, error) {
	x.in.advance(1) // <
	var name []byte
	for {
		b := x.in.buf[x.in.pos:]
		i := indexStartName(b)
		if i < 0 {
			name = append(name, b...)
			x.in.advance(len(b))
			if !x.in.ensure(1) {
				return event{}, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
			}
			continue
		}
		if name == nil {
			name = b[:i:i]
		} else {
			name = append(name, b[:i]...)
		}
		x.in.advance(i)
		break
	}
	if len(name) == 0 {
		return event{}, x.broken(fmt.Errorf("syntax error: a tag with no name"))
	}
	// Keep the name before reading attributes: a tag that crosses a buffer
	// boundary refills the buffer, and the name may still point into it.
	nameStr := x.intern(name)
	attrs := x.attrs[:0]
	quote := byte(0)
	for {
		b := x.in.buf[x.in.pos:]
		if len(b) == 0 {
			if !x.in.ensure(1) {
				return event{}, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
			}
			continue
		}
		if quote != 0 {
			i := bytes.IndexByte(b, quote)
			if i < 0 {
				attrs = append(attrs, b...)
				x.in.advance(len(b))
				if !x.in.ensure(1) {
					return event{}, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
				}
				continue
			}
			attrs = append(attrs, b[:i+1]...)
			x.in.advance(i + 1)
			quote = 0
			continue
		}
		i := indexAttrStop(b)
		if i < 0 {
			attrs = append(attrs, b...)
			x.in.advance(len(b))
			if !x.in.ensure(1) {
				return event{}, x.broken(fmt.Errorf("syntax error: tag not closed: `>` not found before end of input"))
			}
			continue
		}
		if b[i] == '>' {
			attrs = append(attrs, b[:i]...)
			x.in.advance(i + 1)
			break
		}
		attrs = append(attrs, b[:i+1]...)
		x.in.advance(i + 1)
		if b[i] == '"' || b[i] == '\'' {
			quote = b[i]
		}
	}
	x.attrs = attrs
	selfClosing := false
	for len(attrs) > 0 && (attrs[len(attrs)-1] == ' ' || attrs[len(attrs)-1] == '\t' || attrs[len(attrs)-1] == '\r' || attrs[len(attrs)-1] == '\n') {
		attrs = attrs[:len(attrs)-1]
	}
	if len(attrs) > 0 && attrs[len(attrs)-1] == '/' {
		selfClosing = true
		attrs = attrs[:len(attrs)-1]
	}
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
		i := len(b)
		if j := bytes.IndexByte(b, '<'); j >= 0 {
			i = j
			if k := bytes.IndexByte(b[:j], '&'); k >= 0 {
				i = k
			}
		} else if j := bytes.IndexByte(b, '&'); j >= 0 {
			i = j
		}
		if i > 0 {
			if out == nil && i < len(b) && bytes.IndexByte(b[:i], '\r') < 0 {
				// A complete run: hand back the buffer as it is. The parser
				// uses the text before asking for the next event.
				seg := b[:i:i]
				x.in.advance(i)
				return seg, b[i] == '&'
			}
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
	if bytes.IndexByte(seg, '\r') < 0 {
		return append(dst, seg...)
	}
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
		b := x.in.buf[x.in.pos:]
		i := bytes.IndexAny(b, ";<")
		if i < 0 {
			if len(name)+len(b) > 256 {
				return "", x.broken(fmt.Errorf("syntax error: unclosed entity reference"))
			}
			name = append(name, b...)
			x.in.advance(len(b))
			if !x.in.ensure(1) {
				return "", x.broken(fmt.Errorf("syntax error: unclosed entity reference"))
			}
			continue
		}
		if b[i] == '<' {
			return "", x.broken(fmt.Errorf("syntax error: unclosed entity reference"))
		}
		if len(name)+i > 256 {
			return "", x.broken(fmt.Errorf("syntax error: unclosed entity reference"))
		}
		name = append(name, b[:i]...)
		x.in.advance(i + 1)
		return string(name), nil
	}
}
