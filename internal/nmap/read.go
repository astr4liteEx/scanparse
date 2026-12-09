// A reader that replaces invalid UTF-8 with U+FFFD before encoding/xml sees
// it, and counts the replacements for a warning. nmap writes UTF-8, but scans
// are untrusted input like .nessus files.

package nmap

import (
	"io"
	"unicode/utf8"
)

const inputChunk = 64 * 1024

var replacement = []byte("\uFFFD")

type replacingReader struct {
	src      io.Reader
	carry    []byte
	out      []byte
	scratch  []byte
	eof      bool
	err      error
	replaced uint64
}

func newReplacingReader(src io.Reader) *replacingReader {
	return &replacingReader{src: src, scratch: make([]byte, inputChunk)}
}

func (r *replacingReader) Read(p []byte) (int, error) {
	for len(r.out) == 0 {
		if r.eof {
			if r.err != nil {
				return 0, r.err
			}
			return 0, io.EOF
		}
		n, err := r.src.Read(r.scratch)
		if n > 0 {
			raw := make([]byte, 0, len(r.carry)+n)
			raw = append(raw, r.carry...)
			raw = append(raw, r.scratch[:n]...)
			r.carry = r.carry[:0]
			r.push(raw, err == io.EOF)
		} else if err == io.EOF {
			r.push(r.carry, true)
			r.carry = r.carry[:0]
		}
		if err != nil {
			r.eof = true
			if err != io.EOF {
				r.err = err
			}
		} else if n == 0 {
			continue
		}
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

// push appends raw with invalid sequences replaced, holding an incomplete
// trailing sequence unless this is the end of the input.
func (r *replacingReader) push(raw []byte, eof bool) {
	for len(raw) > 0 {
		if !utf8.FullRune(raw) {
			if !eof {
				r.carry = append(r.carry, raw...)
				return
			}
			r.out = append(r.out, replacement...)
			r.replaced++
			return
		}
		c, size := utf8.DecodeRune(raw)
		if c != utf8.RuneError || size > 1 {
			r.out = append(r.out, raw[:size]...)
			raw = raw[size:]
			continue
		}
		r.out = append(r.out, replacement...)
		r.replaced++
		raw = raw[1:]
	}
}
