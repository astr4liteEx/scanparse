// Package scanner is scanparse's one scanner contract and registry. A scanner
// names the XML roots it writes, whether the source and stream verbs can read
// it, the lossless kinds it has (if any), the shared kinds it emits, and
// whether its observations carry a downstream matching key.
//
// The routing in the source and stream commands and the annotations their
// --describe answers advertise come from this registry. Nessus and nmap are
// built-in implementations registered at startup; later steps register pack-
// and adapter-backed implementations behind the same interface.
package scanner

import (
	"fmt"
	"slices"
)

// Name is the scanner name records carry (observation.scanner).
type Name string

const (
	None   Name = ""
	Nessus Name = "nessus"
	Nmap   Name = "nmap"
)

// Descriptor is one scanner's support contract.
type Descriptor struct {
	// Name is the scanner name records carry (observation.scanner).
	Name Name
	// Roots are the XML root element names that name this scanner.
	Roots []string
	// Input is the format a command that accepts only this scanner advertises.
	Input string
	// Stream says results, items, merge and diff read this scanner's XML.
	Stream bool
	// Assets says `assets` reads this scanner's XML.
	Assets bool
	// Lossless lists the scanner-specific lossless kinds it can emit; empty
	// means it has none and --raw is refused.
	Lossless []string
	// ObservationKind is the shared kind its results become.
	ObservationKind string
	// SharedKinds are the shared kinds `assets` can emit for it.
	SharedKinds []string
	// Packages says `assets --packages` has package lists to add.
	Packages bool
	// MatchKey says its observations carry a stable downstream matching key.
	// Nmap has no such key yet (U13): its observations are inventory-only and
	// no plugin ID is synthesized from an NSE script id.
	MatchKey bool
}

// Scanner is one scanner implementation. Commands depend on this small
// interface and its Descriptor, not on a closed table of names; the built-ins
// register here, and later pack and adapter implementations join them.
type Scanner interface {
	Descriptor() Descriptor
}

// Registry is an ordered, duplicate-free set of scanners. Lookup uses a map
// for direct name resolution; every ordered answer follows registration order,
// so detection and --describe do not depend on map iteration.
type Registry struct {
	scanners []Scanner
	byName   map[Name]Scanner
}

// NewRegistry builds a registry from scanners in the order given.
func NewRegistry(scanners ...Scanner) (*Registry, error) {
	r := &Registry{byName: make(map[Name]Scanner, len(scanners))}
	for _, s := range scanners {
		if err := r.Register(s); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Register adds one scanner. A nil scanner, an empty name or a name that is
// already registered is an error; a registry never silently replaces one
// scanner with another.
func (r *Registry) Register(s Scanner) error {
	if s == nil {
		return fmt.Errorf("scanner: cannot register a nil scanner")
	}
	name := s.Descriptor().Name
	if name == None {
		return fmt.Errorf("scanner: cannot register an empty scanner name")
	}
	if _, ok := r.byName[name]; ok {
		return fmt.Errorf("scanner: duplicate scanner name %q", name)
	}
	r.byName[name] = s
	r.scanners = append(r.scanners, s)
	return nil
}

// Lookup names a registered scanner.
func (r *Registry) Lookup(name Name) (Scanner, bool) {
	s, ok := r.byName[name]
	return s, ok
}

// ByRoot finds the scanner whose XML root is root.
func (r *Registry) ByRoot(root string) (Scanner, bool) {
	for _, s := range r.scanners {
		if slices.Contains(s.Descriptor().Roots, root) {
			return s, true
		}
	}
	return nil, false
}

// All returns every registered scanner in registration order.
func (r *Registry) All() []Scanner { return slices.Clone(r.scanners) }

// Streamable lists the scanners whose XML the stream verbs read.
func (r *Registry) Streamable() []Scanner {
	var out []Scanner
	for _, s := range r.scanners {
		if s.Descriptor().Stream {
			out = append(out, s)
		}
	}
	return out
}

// AssetScanners lists the scanners `assets` reads.
func (r *Registry) AssetScanners() []Scanner {
	var out []Scanner
	for _, s := range r.scanners {
		if s.Descriptor().Assets {
			out = append(out, s)
		}
	}
	return out
}

// builtin is an embedded scanner pack.
type builtin struct {
	descriptor Descriptor
}

func (b builtin) Descriptor() Descriptor { return b.descriptor }

var builtins = []Scanner{
	builtin{descriptor: Descriptor{
		Name:            Nessus,
		Roots:           []string{"NessusClientData_v2", "NessusClientData"},
		Input:           "xml/nessus",
		Stream:          true,
		Assets:          true,
		Lossless:        []string{"nessus-result", "nessus-host", "nessus-scan"},
		ObservationKind: "observation",
		SharedKinds:     []string{"host", "component", "service"},
		Packages:        true,
		MatchKey:        true,
	}},
	builtin{descriptor: Descriptor{
		Name:            Nmap,
		Roots:           []string{"nmaprun"},
		Input:           "xml/nmap",
		Stream:          true,
		Assets:          true,
		ObservationKind: "observation",
		SharedKinds:     []string{"host", "component", "service"},
		MatchKey:        false,
	}},
}

// Builtins returns the embedded scanner packs in registration order.
func Builtins() []Scanner { return slices.Clone(builtins) }

// registry is the package registry the commands use. It is built once, at
// startup, from the embedded packs.
var registry = mustRegistry(Builtins()...)

func mustRegistry(scanners ...Scanner) *Registry {
	r, err := NewRegistry(scanners...)
	if err != nil {
		panic("scanner: built-in registry: " + err.Error())
	}
	return r
}

// All returns every registered scanner in a stable order.
func All() []Scanner { return registry.All() }

// Lookup names a registered scanner.
func Lookup(name Name) (Scanner, bool) { return registry.Lookup(name) }

// ByRoot finds the scanner whose XML root is root.
func ByRoot(root string) (Scanner, bool) { return registry.ByRoot(root) }

// HasLossless reports whether the scanner can emit kind.
func (d Descriptor) HasLossless(kind string) bool {
	return slices.Contains(d.Lossless, kind)
}

// Inputs lists the format names a command accepting these scanners advertises.
func Inputs(scanners []Scanner) string {
	if len(scanners) == 0 {
		return ""
	}
	inputs := make([]string, 0, len(scanners))
	for _, s := range scanners {
		input := s.Descriptor().Input
		if !slices.Contains(inputs, input) {
			inputs = append(inputs, input)
		}
	}
	if len(inputs) == 1 {
		return inputs[0]
	}
	return "xml/scan"
}

// Streamable lists the scanners whose XML the stream verbs read.
func Streamable() []Scanner { return registry.Streamable() }

// AssetScanners lists the scanners `assets` reads.
func AssetScanners() []Scanner { return registry.AssetScanners() }
