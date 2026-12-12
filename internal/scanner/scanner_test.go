package scanner

import (
	"strings"
	"testing"
)

func TestOneContractPerScanner(t *testing.T) {
	for _, name := range []Name{Nessus, Nmap} {
		s, ok := Lookup(name)
		if !ok {
			t.Fatalf("%s has no descriptor", name)
		}
		d := s.Descriptor()
		if d.Name != name || len(d.Roots) == 0 || d.Input == "" {
			t.Fatalf("%s descriptor = %+v", name, d)
		}
		if len(d.SharedKinds) != 3 || d.ObservationKind != "observation" {
			t.Fatalf("%s shared kinds = %+v", name, d)
		}
		for _, root := range d.Roots {
			got, ok := ByRoot(root)
			if !ok || got.Descriptor().Name != name {
				t.Fatalf("root %q resolves to %+v, want %s", root, got, name)
			}
		}
	}
}

func TestNmapHasNoLosslessKindAndNoMatchingKey(t *testing.T) {
	s, ok := Lookup(Nmap)
	if !ok {
		t.Fatal("nmap has no descriptor")
	}
	d := s.Descriptor()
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
	nd := n.Descriptor()
	if !nd.MatchKey || !nd.HasLossless("nessus-result") || !nd.Packages {
		t.Errorf("nessus descriptor = %+v", nd)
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
	if got := Inputs([]Scanner{nessus}); got != "xml/nessus" {
		t.Errorf("one input = %q, want xml/nessus", got)
	}
}

func TestRegistryLookup(t *testing.T) {
	r, err := NewRegistry(Builtins()...)
	if err != nil {
		t.Fatal(err)
	}
	var order []Name
	for _, s := range r.All() {
		order = append(order, s.Descriptor().Name)
	}
	if got := strings.Join(nameStrings(order), ","); got != "nessus,nmap" {
		t.Fatalf("registration order = %s, want nessus,nmap", got)
	}
	for _, name := range []Name{Nessus, Nmap} {
		s, ok := r.Lookup(name)
		if !ok || s.Descriptor().Name != name {
			t.Fatalf("Lookup(%s) = %+v, %v", name, s, ok)
		}
	}
}

func TestRegistryRootDetection(t *testing.T) {
	r, err := NewRegistry(Builtins()...)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]Name{
		"NessusClientData_v2": Nessus,
		"NessusClientData":    Nessus,
		"nmaprun":             Nmap,
	}
	for root, want := range cases {
		s, ok := r.ByRoot(root)
		if !ok || s.Descriptor().Name != want {
			t.Errorf("ByRoot(%q) = %+v, %v; want %s", root, s, ok, want)
		}
	}
}

func TestRegistryUnknownScanner(t *testing.T) {
	r, err := NewRegistry(Builtins()...)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Lookup("acme"); ok {
		t.Fatal("unknown scanner got a descriptor")
	}
	if _, ok := r.Lookup(None); ok {
		t.Fatal("the empty scanner got a descriptor")
	}
	if _, ok := r.ByRoot("report"); ok {
		t.Fatal("unknown root got a descriptor")
	}
}

func TestRegistryRejectsDuplicateNames(t *testing.T) {
	one := builtin{descriptor: Descriptor{Name: "acme"}}
	if _, err := NewRegistry(one, one); err == nil || !strings.Contains(err.Error(), `duplicate scanner name "acme"`) {
		t.Fatalf("duplicate names error = %v", err)
	}
	r, err := NewRegistry(one)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Register(one); err == nil {
		t.Fatal("Register accepted a duplicate scanner name")
	}
	if _, err := NewRegistry(builtin{}); err == nil {
		t.Fatal("an empty scanner name was registered")
	}
}

func nameStrings(names []Name) []string {
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = string(name)
	}
	return out
}
