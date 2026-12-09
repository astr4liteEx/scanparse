package nessus

import (
	"io"
	"strings"
	"testing"
)

func through(bytes []byte) (string, uint64) {
	in := newInput(strings.NewReader(string(bytes)))
	s, err := io.ReadAll(in)
	if err != nil {
		panic(err)
	}
	return string(s), in.replaced
}

func TestPassesValidUTF8Through(t *testing.T) {
	got, n := through([]byte("café\n"))
	if got != "café\n" || n != 0 {
		t.Fatalf("%q %d", got, n)
	}
}

func TestReplacesInvalidBytes(t *testing.T) {
	got, n := through([]byte{'a', 0xff, 'b', 0xc3})
	if got != "a\uFFFDb\uFFFD" || n != 2 {
		t.Fatalf("%q %d", got, n)
	}
}

func TestKeepsASequenceSplitAcrossChunks(t *testing.T) {
	data := make([]byte, inputChunk-1)
	for i := range data {
		data[i] = 'x'
	}
	data = append(data, []byte("é")...)
	got, n := through(data)
	if n != 0 {
		t.Fatalf("replaced %d", n)
	}
	if !strings.HasSuffix(got, "é") {
		t.Fatalf("tail = %q", got[len(got)-4:])
	}
}

func TestCountsConsumedLines(t *testing.T) {
	in := newInput(strings.NewReader("a\nb\nc"))
	if in.line != 1 {
		t.Fatalf("line = %d", in.line)
	}
	in.ensure(5)
	in.advance(5)
	if in.line != 3 {
		t.Fatalf("line = %d", in.line)
	}
}
