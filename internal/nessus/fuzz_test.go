package nessus

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/astr4liteEx/scanparse/internal/diag"
)

// countVisitor reads everything and keeps only counts, so fuzzing measures the
// parser rather than the record builders.
type countVisitor struct {
	Noop
	hosts, items, below int
}

func (v *countVisitor) Host(*Host)             { v.hosts++ }
func (v *countVisitor) Item(*Host, ReportItem) { v.items++ }
func (v *countVisitor) Below(*Host, uint8)     { v.below++ }

func FuzzParse(f *testing.F) {
	seeds := [][]byte{
		[]byte(scanXML),
		[]byte("<NessusClientData_v2/>"),
		[]byte("<NessusClientData_v2><Report><ReportHost name=\"h\"><ReportItem port=\"1\" svc_name=\"a\" protocol=\"tcp\" severity=\"0\" pluginID=\"2\" pluginName=\"n\" pluginFamily=\"f\"/></ReportHost></Report></NessusClientData_v2>"),
		[]byte("<!DOCTYPE x><NessusClientData_v2/>"),
		[]byte("caf\xc3\xa9"),
	}
	// Real fixtures make good seeds when the test runs from the package dir.
	for _, name := range []string{"pro-10.nessus", "hostile/broken.nessus", "hostile/invalid-utf8.nessus"} {
		if data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "scans", name)); err == nil {
			seeds = append(seeds, data)
		}
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4<<20 {
			t.Skip()
		}
		var v countVisitor
		d := diag.New(io.Discard)
		Parse(bytes.NewReader(data), "fuzz", Options{Output: true, ReadPolicy: true}, &v, d)
	})
}
