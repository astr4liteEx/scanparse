// Root element detection for XML inputs. scanparse reads more than one scanner,
// and the format is detected from the content (protocol P?/C4), not the file
// name. The root name is enough to choose the parser; the parsers still own
// their prolog rules.

package input

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// Scanner is the scanner whose XML a Format holds.
type Scanner string

const (
	ScannerNone   Scanner = ""
	ScannerNessus Scanner = "nessus"
	ScannerNmap   Scanner = "nmap"
)

// maxProlog is how far the root-element search looks. nmap's fixed doctype
// and declaration are far shorter; a larger prolog falls back to the Nessus
// error path rather than buffering an unbounded prefix.
const maxProlog = 8 << 10

// xmlRoot peeks at the XML prolog and returns its root element name without
// consuming anything. It returns "" when the name cannot be found within
// maxProlog, or when the input does not start like XML.
func xmlRoot(r *bufio.Reader) (string, error) {
	limit := maxProlog
	if size := r.Size(); size > 0 && size < limit {
		limit = size
	}
	for n := 1; n <= limit; n++ {
		b, err := r.Peek(n)
		if len(b) < n {
			if err == nil {
				continue
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
				return "", err
			}
			root, done := rootIn(b, true)
			if done {
				return root, nil
			}
			return "", nil
		}
		root, done := rootIn(b, false)
		if done {
			return root, nil
		}
	}
	return "", nil
}

// rootIn scans a prolog prefix. done means the root name has been decided
// (possibly empty), so no more bytes are needed.
func rootIn(b []byte, eof bool) (string, bool) {
	i := 0
	for {
		for i < len(b) && isSpace(b[i]) {
			i++
		}
		if i >= len(b) {
			return "", eof
		}
		if b[i] != '<' {
			return "", true
		}
		rest := b[i:]
		switch {
		case bytes.HasPrefix(rest, []byte("<!--")):
			end := bytes.Index(rest[4:], []byte("-->"))
			if end < 0 {
				return "", eof
			}
			i += 4 + end + 3
		case bytes.HasPrefix(rest, []byte("<?")):
			end := bytes.Index(rest[2:], []byte("?>"))
			if end < 0 {
				return "", eof
			}
			i += 2 + end + 2
		case bytes.HasPrefix(rest, []byte("<![CDATA[")):
			return "", true
		case bytes.HasPrefix(rest, []byte("<!")):
			end, ok := directiveEnd(rest)
			if !ok {
				return "", eof
			}
			i += end
		case bytes.HasPrefix(rest, []byte("</")):
			return "", true
		default:
			j := i + 1
			for j < len(b) {
				c := b[j]
				if isSpace(c) || c == '/' || c == '>' {
					break
				}
				j++
			}
			if j == len(b) {
				if eof {
					return string(b[i+1 : j]), true
				}
				return "", false
			}
			return string(b[i+1 : j]), true
		}
	}
}

// directiveEnd returns the length of a <! ... > declaration, honouring
// quotes and an internal subset bracket.
func directiveEnd(b []byte) (int, bool) {
	quote := byte(0)
	depth := 0
	for i := 2; i < len(b); i++ {
		c := b[i]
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
				return i + 1, true
			}
		}
	}
	return 0, false
}

func scannerOf(root string) Scanner {
	switch root {
	case "nmaprun":
		return ScannerNmap
	case "NessusClientData", "NessusClientData_v2":
		return ScannerNessus
	default:
		return ScannerNone
	}
}
