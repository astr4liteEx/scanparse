package pack

import (
	"encoding/json"
	"strings"

	"github.com/astr4liteEx/scanparse/internal/scanner"
)

// FromDescriptor turns an embedded scanner descriptor into the administrative
// view of its built-in pack. Built-ins are never loaded from the registry.
func FromDescriptor(d scanner.Descriptor) *Pack {
	input := d.Input
	if at := strings.IndexByte(input, '/'); at >= 0 {
		input = input[:at]
	}
	p := &Pack{
		SchemaVersion: SchemaVersion,
		ID:            string(d.Name),
		Version:       "1.0.0",
		Name:          string(d.Name) + " scanner",
		Description:   "Built-in " + string(d.Name) + " scanner pack",
		Maintainer:    "scanparse",
		License:       "Apache-2.0",
		Input:         input,
		Capabilities: Capabilities{
			Stream:   d.Stream,
			Assets:   d.Assets,
			Packages: d.Packages,
		},
		Lossless: append([]string{}, d.Lossless...),
		Trust:    TrustBuiltin,
		Enabled:  true,
		Origin:   "built-in",
	}
	kinds := map[string]bool{"observation": d.Stream}
	for _, k := range d.SharedKinds {
		kinds[k] = true
	}
	// Built-in packs have no mapping, but their shared kinds are still
	// advertised; keep them in a built-in-only field order.
	p.builtinKinds = sortedKeys(kinds)
	canon, _ := json.Marshal(map[string]any{
		"id": p.ID, "version": p.Version, "input": p.Input,
		"capabilities": p.Capabilities, "lossless": p.Lossless,
		"shared_kinds": p.builtinKinds,
	})
	p.Canonical = canon
	p.ContentHash = hashBytes(canon)
	return p
}

// Builtins returns the embedded packs in registration order.
func Builtins() []*Pack {
	scanners := scanner.All()
	out := make([]*Pack, 0, len(scanners))
	for _, s := range scanners {
		out = append(out, FromDescriptor(s.Descriptor()))
	}
	return out
}

// Descriptor is the scanner contract view of a data or adapter pack.
func (p *Pack) Descriptor() scanner.Descriptor {
	return scanner.Descriptor{
		Name:            scanner.Name(p.ID),
		Input:           p.Input,
		Stream:          p.Capabilities.Stream,
		Assets:          p.Capabilities.Assets,
		Lossless:        p.Lossless,
		ObservationKind: "observation",
		SharedKinds:     p.SharedKinds(),
		Packages:        p.Capabilities.Packages,
		MatchKey:        false,
	}
}

// ScannerRecord is the administrative scanparse-scanner record for a pack.
func ScannerRecord(p *Pack) map[string]any {
	rec := map[string]any{
		"kind":           "scanparse-scanner",
		"schema_version": 1,
		"id":             p.ID,
		"version":        p.Version,
		"name":           p.Name,
		"input":          p.Input,
		"origin":         p.Origin,
		"trust":          p.Trust,
		"enabled":        p.Enabled,
		"content_hash":   p.ContentHash,
		"adapter":        nil,
		"capabilities": map[string]any{
			"stream":   p.Capabilities.Stream,
			"assets":   p.Capabilities.Assets,
			"packages": p.Capabilities.Packages,
		},
		"shared_kinds": p.SharedKinds(),
	}
	if p.builtinKinds != nil {
		rec["shared_kinds"] = p.builtinKinds
	}
	if p.Adapter != nil {
		status := p.AdapterStatus
		if status == "" {
			status = "not-run"
		}
		rec["adapter"] = map[string]any{
			"command":  p.Adapter.Command,
			"protocol": p.Adapter.Protocol,
			"status":   status,
		}
	}
	if len(p.Lossless) > 0 {
		rec["lossless"] = p.Lossless
	}
	return rec
}
