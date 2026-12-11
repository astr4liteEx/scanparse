package scanner

import "testing"

func TestOneContractPerScanner(t *testing.T) {
	for _, name := range []Scanner{Nessus, Nmap} {
		d, ok := Lookup(name)
		if !ok {
			t.Fatalf("%s has no descriptor", name)
		}
		if d.Name != name || len(d.Roots) == 0 || d.Input == "" {
			t.Fatalf("%s descriptor = %+v", name, d)
		}
		if len(d.SharedKinds) != 3 || d.ObservationKind != "observation" {
			t.Fatalf("%s shared kinds = %+v", name, d)
		}
		for _, root := range d.Roots {
			if got, ok := ByRoot(root); !ok || got.Name != name {
				t.Fatalf("root %q resolves to %+v, want %s", root, got, name)
			}
		}
	}
}

func TestNmapHasNoLosslessKindAndNoMatchingKey(t *testing.T) {
	d, ok := Lookup(Nmap)
	if !ok {
		t.Fatal("nmap has no descriptor")
	}
	if len(d.Lossless) != 0 || d.HasLossless("nessus-result") {
		t.Errorf("nmap lossless kinds = %v, want none", d.Lossless)
	}
	if d.MatchKey {
		t.Error("nmap observations claimed a downstream matching key")
	}
	if d.Packages {
		t.Error("nmap claimed package lists")
	}
	n, _ := Lookup(Nessus)
	if !n.MatchKey || !n.HasLossless("nessus-result") || !n.Packages {
		t.Errorf("nessus descriptor = %+v", n)
	}
}

func TestUnknownRootHasNoDescriptor(t *testing.T) {
	if _, ok := ByRoot("report"); ok {
		t.Fatal("unknown root got a descriptor")
	}
	if _, ok := Lookup(None); ok {
		t.Fatal("the empty scanner got a descriptor")
	}
}

func TestInputStreams(t *testing.T) {
	if got := Inputs(Streamable()); got != "xml/scan" {
		t.Errorf("stream inputs = %q, want xml/scan", got)
	}
	nessus, _ := Lookup(Nessus)
	if got := Inputs([]Descriptor{nessus}); got != "xml/nessus" {
		t.Errorf("one input = %q, want xml/nessus", got)
	}
}
