package app

import (
	"bufio"
	"errors"
	"io"
	"os"
)

// inputNames checks the arguments naming inputs: files, or - for stdin, with
// no arguments meaning stdin when it isn't a terminal.
func inputNames(args []string, stdinTTY bool) ([]string, error) {
	names := args
	if len(names) == 0 {
		if stdinTTY {
			return nil, errNoInput
		}
		names = []string{"-"}
	}
	consoles := 0
	for _, name := range names {
		if name == "-" {
			consoles++
		}
	}
	if consoles > 1 {
		return nil, errStdinTwice
	}
	return names, nil
}

// open opens a named scan.
func open(name string) (io.ReadCloser, error) { return os.Open(name) }

// format is what an input holds, judged by its first byte.
type format struct {
	kind formatKind
	byte byte // for formatOther, the first byte, for the message
}

type formatKind int

const (
	formatXML formatKind = iota
	formatJSONL
	formatEmpty
	formatOther
)

// sniff looks at the first non-whitespace byte, consuming a UTF-8 BOM and
// leading whitespace. '<' is XML and '{' is JSON Lines. It leaves the first
// byte of the input unread.
func sniff(r *bufio.Reader) (format, error) {
	first := true
	for {
		b, err := r.Peek(1)
		if len(b) == 0 {
			if errors.Is(err, io.EOF) {
				return format{kind: formatEmpty}, nil
			}
			return format{}, err
		}
		if first {
			first = false
			if b[0] == 0xEF {
				head, err := r.Peek(3)
				if len(head) == 3 && head[0] == 0xEF && head[1] == 0xBB && head[2] == 0xBF {
					if _, err := r.Discard(3); err != nil {
						return format{}, err
					}
					continue
				}
				if len(head) < 3 && !errors.Is(err, io.EOF) {
					return format{}, err
				}
			}
		}
		if isSpace(b[0]) {
			if _, err := r.Discard(1); err != nil {
				return format{}, err
			}
			continue
		}
		switch b[0] {
		case '<':
			return format{kind: formatXML}, nil
		case '{':
			return format{kind: formatJSONL}, nil
		default:
			return format{kind: formatOther, byte: b[0]}, nil
		}
	}
}

// isSpace is the ASCII whitespace the Rust version skips.
func isSpace(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '\f':
		return true
	default:
		return false
	}
}
