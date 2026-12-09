// The byte stream the XML parser reads: invalid UTF-8 replaced with U+FFFD,
// and lines counted so messages can say where they are.

package nessus

import (
	"bytes"
	"io"
	"unicode/utf8"
)

const inputChunk = 64 * 1024

var replacement = []byte("\uFFFD")

type input struct {
	src      io.Reader
	buf      []byte
	pos      int
	carry    []byte
	scratch  []byte
	raw      []byte
	eof      bool
	readErr  error
	line     uint64 // 1 + newlines consumed so far
	replaced uint64
}

func newInput(src io.Reader) *input {
	return &input{src: src, line: 1, scratch: make([]byte, inputChunk)}
}

// fill appends one validated block to buf. It returns a read error once.
func (in *input) fill() error {
	if in.eof {
		return in.readErr
	}
	if in.pos > 0 {
		n := copy(in.buf, in.buf[in.pos:])
		in.buf = in.buf[:n]
		in.pos = 0
	}
	for {
		n, err := in.src.Read(in.scratch)
		if n == 0 && err == nil {
			continue
		}
		if n > 0 {
			raw := in.raw[:0]
			raw = append(raw, in.carry...)
			raw = append(raw, in.scratch[:n]...)
			in.raw = raw
			in.carry = in.carry[:0]
			in.pushValid(raw, err == io.EOF)
		} else if err == io.EOF {
			in.pushValid(in.carry, true)
			in.carry = in.carry[:0]
		}
		if err != nil {
			in.eof = true
			if err != io.EOF {
				in.readErr = err
			}
		}
		return in.readErr
	}
}

// pushValid appends raw with invalid sequences replaced, keeping an incomplete
// sequence at the end for the next chunk (unless at EOF).
func (in *input) pushValid(raw []byte, eof bool) {
	// Almost every chunk is valid: append it in one go. The per-byte pass
	// below is only for invalid sequences and a split final sequence.
	if utf8.Valid(raw) {
		in.buf = append(in.buf, raw...)
		return
	}
	for len(raw) > 0 {
		if !utf8.FullRune(raw) {
			if !eof {
				in.carry = append(in.carry, raw...)
				return
			}
			in.buf = append(in.buf, replacement...)
			in.replaced++
			return
		}
		r, size := utf8.DecodeRune(raw)
		if r != utf8.RuneError || size > 1 {
			in.buf = append(in.buf, raw[:size]...)
			raw = raw[size:]
			continue
		}
		in.buf = append(in.buf, replacement...)
		in.replaced++
		raw = raw[1:]
	}
}

// ensure makes at least n bytes available unless the input ends first.
func (in *input) ensure(n int) bool {
	for len(in.buf)-in.pos < n && !in.eof {
		if err := in.fill(); err != nil && in.eof {
			break
		}
	}
	return len(in.buf)-in.pos >= n
}

// atEOF reports whether every byte has been consumed and no more will come.
func (in *input) atEOF() bool { return in.pos == len(in.buf) && in.eof }

// advance consumes n bytes, counting their newlines.
func (in *input) advance(n int) {
	end := in.pos + n
	if end > len(in.buf) {
		end = len(in.buf)
	}
	if end > in.pos {
		if end == in.pos+1 {
			if in.buf[in.pos] == '\n' {
				in.line++
			}
		} else {
			in.line += uint64(bytes.Count(in.buf[in.pos:end], []byte{'\n'}))
		}
	}
	in.pos = end
}

// Read implements io.Reader for tests and callers that only need the stream.
func (in *input) Read(p []byte) (int, error) {
	for len(in.buf)-in.pos == 0 {
		if in.eof {
			return 0, io.EOF
		}
		if err := in.fill(); err != nil && in.eof && len(in.buf)-in.pos == 0 {
			return 0, err
		}
	}
	n := copy(p, in.buf[in.pos:])
	in.advance(n)
	return n, nil
}
