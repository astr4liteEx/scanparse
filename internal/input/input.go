// Package input names, opens and identifies the inputs a verb reads: files,
// or - for stdin. With no arguments, stdin is read when it isn't a terminal.
package input

import (
	"bufio"
	"errors"
	"io"
	"os"

	"github.com/astr4liteEx/scanparse/internal/scanner"
)

// ErrNoInput and ErrStdinTwice are the two usage errors every multi-input
// verb shares.
var (
	ErrNoInput    = errors.New("no input: name a scan, or pipe one in")
	ErrStdinTwice = errors.New("stdin can be read once: give - at most once")
)

// Names checks the arguments naming inputs: files, or - for stdin, with no
// arguments meaning stdin when it isn't a terminal.
func Names(args []string, stdinTTY bool) ([]string, error) {
	names := args
	if len(names) == 0 {
		if stdinTTY {
			return nil, ErrNoInput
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
		return nil, ErrStdinTwice
	}
	return names, nil
}

// Open opens a named input; - is the supplied stdin.
func Open(name string, stdin io.Reader) (io.ReadCloser, error) {
	if name == "-" {
		return io.NopCloser(stdin), nil
	}
	return os.Open(name)
}

// Kind is what an input holds.
type Kind int

const (
	XML Kind = iota
	JSONL
	Empty
	Other
)

// Format is a sniffed input: its kind, for XML its root element and scanner,
// and for Other the first byte, for the message.
type Format struct {
	Kind    Kind
	First   byte
	Root    string
	Scanner scanner.Name
}

// Sniff looks at the first non-whitespace byte, consuming a UTF-8 BOM and
// leading whitespace. '<' is XML and '{' is JSON Lines; for XML it also peeks
// at the root element to name the scanner. It leaves the rest of the input
// unread.
func Sniff(r *bufio.Reader) (Format, error) {
	first := true
	for {
		b, err := r.Peek(1)
		if len(b) == 0 {
			if errors.Is(err, io.EOF) {
				return Format{Kind: Empty}, nil
			}
			return Format{}, err
		}
		if first {
			first = false
			if b[0] == 0xEF {
				head, err := r.Peek(3)
				if len(head) == 3 && head[0] == 0xEF && head[1] == 0xBB && head[2] == 0xBF {
					if _, err := r.Discard(3); err != nil {
						return Format{}, err
					}
					continue
				}
				if len(head) < 3 && !errors.Is(err, io.EOF) {
					return Format{}, err
				}
			}
		}
		if isSpace(b[0]) {
			if _, err := r.Discard(1); err != nil {
				return Format{}, err
			}
			continue
		}
		switch b[0] {
		case '<':
			root, err := xmlRoot(r)
			if err != nil {
				return Format{}, err
			}
			s, ok := scanner.ByRoot(root)
			if !ok {
				return Format{Kind: XML, Root: root}, nil
			}
			return Format{Kind: XML, Root: root, Scanner: s.Descriptor().Name}, nil
		case '{':
			return Format{Kind: JSONL}, nil
		default:
			return Format{Kind: Other, First: b[0]}, nil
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
