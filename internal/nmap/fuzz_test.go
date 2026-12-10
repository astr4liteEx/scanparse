package nmap

import (
	"bytes"
	"io"
	"testing"

	"github.com/astr4liteEx/scanparse/internal/diag"
)

// FuzzParse checks that hostile XML cannot panic the reader. The parser is a
// scanner for untrusted input, like internal/nessus's.
func FuzzParse(f *testing.F) {
	f.Add([]byte(`<nmaprun><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/></host></nmaprun>`))
	f.Add([]byte(`<nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/><script id="x" output="y"/></port></ports></host></nmaprun>`))
	f.Add([]byte(`<nmaprun><host><os><osmatch name="Linux"><osclass osfamily="Linux"><cpe>cpe:/o:linux</cpe></osclass></osmatch></os></host></nmaprun>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		d := diag.New(io.Discard)
		Parse(bytes.NewReader(data), "fuzz.xml", d, func(*Host) bool { return true })
	})
}
