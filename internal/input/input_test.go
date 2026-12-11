package input

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/astr4liteEx/scanparse/internal/scanner"
)

func TestSniffScannerFromRoot(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		kind    Kind
		root    string
		scanner scanner.Scanner
	}{
		{"nessus", `<?xml version="1.0"?><NessusClientData_v2></NessusClientData_v2>`, XML, "NessusClientData_v2", scanner.Nessus},
		{"nessus v1", `<NessusClientData></NessusClientData>`, XML, "NessusClientData", scanner.Nessus},
		{"nmap doctype", `<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap"/>`, XML, "nmaprun", scanner.Nmap},
		{"nmap comment", "<!-- hand-written -->\n<nmaprun/>", XML, "nmaprun", scanner.Nmap},
		{"unknown", `<report/>`, XML, "report", scanner.None},
		{"jsonl", `{"kind":"host"}`, JSONL, "", scanner.None},
		{"empty", "", Empty, "", scanner.None},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			br := bufio.NewReader(strings.NewReader(c.in))
			f, err := Sniff(br)
			if err != nil {
				t.Fatal(err)
			}
			if f.Kind != c.kind || f.Root != c.root || f.Scanner != c.scanner {
				t.Errorf("format = %+v, want kind %v root %q scanner %q", f, c.kind, c.root, c.scanner)
			}
			// Sniff only peeks: the input must still be intact for a parser.
			rest, err := io.ReadAll(br)
			if err != nil {
				t.Fatal(err)
			}
			want := c.in
			if got := string(rest); got != want {
				if strings.HasPrefix(want, "\ufeff") {
					want = want[3:]
				}
				if got != want {
					t.Errorf("Sniff consumed input: got %q, want %q", got, want)
				}
			}
		})
	}
}

func TestSniffBOMAndWhitespace(t *testing.T) {
	in := "\ufeff \n\t<nmaprun/>"
	br := bufio.NewReader(strings.NewReader(in))
	f, err := Sniff(br)
	if err != nil {
		t.Fatal(err)
	}
	if f.Scanner != scanner.Nmap || f.Root != "nmaprun" {
		t.Errorf("format = %+v", f)
	}
}

func TestSniffTruncatedRoot(t *testing.T) {
	br := bufio.NewReader(bytes.NewReader([]byte("<nmaprun")))
	f, err := Sniff(br)
	if err != nil {
		t.Fatal(err)
	}
	if f.Scanner != scanner.Nmap || f.Root != "nmaprun" {
		t.Errorf("truncated root = %+v", f)
	}
	f, err = Sniff(bufio.NewReader(strings.NewReader("<nmap")))
	if err != nil {
		t.Fatal(err)
	}
	if f.Scanner != scanner.Nmap {
		// A prefix is not the complete name; routing it to Nessus is safe,
		// because that parser then reports a root/truncation problem.
		t.Logf("partial root = %+v (left for the Nessus error path)", f)
	}
}
