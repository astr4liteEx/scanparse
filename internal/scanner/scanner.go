// Package scanner is scanparse's one scanner contract. It names the XML roots
// each scanner writes, whether the source and stream verbs can read it, the
// lossless kinds it has (if any), the shared kinds it emits, and whether its
// observations carry a downstream matching key.
//
// The routing in the source and stream commands and the annotations their
// --describe answers advertise come from these descriptors. The set is closed:
// a scanner needs a parser package and a descriptor here, not a new command
// path.
package scanner

import "slices"

// Scanner is the scanner whose XML an input holds.
type Scanner string

const (
	None   Scanner = ""
	Nessus Scanner = "nessus"
	Nmap   Scanner = "nmap"
)

// Descriptor is one scanner's support contract.
type Descriptor struct {
	// Name is the scanner name records carry (observation.scanner).
	Name Scanner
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

var descriptors = []Descriptor{
	{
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
	},
	{
		Name:            Nmap,
		Roots:           []string{"nmaprun"},
		Input:           "xml/nmap",
		Stream:          true,
		Assets:          true,
		ObservationKind: "observation",
		SharedKinds:     []string{"host", "component", "service"},
		MatchKey:        false,
	},
}

// All returns every descriptor in a stable order.
func All() []Descriptor { return descriptors }

// Lookup names a scanner's descriptor.
func Lookup(name Scanner) (Descriptor, bool) {
	for _, d := range descriptors {
		if d.Name == name {
			return d, true
		}
	}
	return Descriptor{}, false
}

// ByRoot finds the scanner whose XML root is root.
func ByRoot(root string) (Descriptor, bool) {
	for _, d := range descriptors {
		if slices.Contains(d.Roots, root) {
			return d, true
		}
	}
	return Descriptor{}, false
}

// HasLossless reports whether the scanner can emit kind.
func (d Descriptor) HasLossless(kind string) bool {
	return slices.Contains(d.Lossless, kind)
}

// Inputs lists the format names a command accepting these scanners advertises.
func Inputs(ds []Descriptor) string {
	if len(ds) == 0 {
		return ""
	}
	inputs := make([]string, 0, len(ds))
	for _, d := range ds {
		if !slices.Contains(inputs, d.Input) {
			inputs = append(inputs, d.Input)
		}
	}
	if len(inputs) == 1 {
		return inputs[0]
	}
	return "xml/scan"
}

// Streamable lists the scanners whose XML the stream verbs read.
func Streamable() []Descriptor {
	var out []Descriptor
	for _, d := range descriptors {
		if d.Stream {
			out = append(out, d)
		}
	}
	return out
}

// AssetScanners lists the scanners `assets` reads.
func AssetScanners() []Descriptor {
	var out []Descriptor
	for _, d := range descriptors {
		if d.Assets {
			out = append(out, d)
		}
	}
	return out
}
