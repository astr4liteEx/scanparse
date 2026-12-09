package assets

import "github.com/astr4liteEx/chainkit/record"

// component is an extracted operating system, hardware device or piece of
// software, before it is tied to a host record and emitted with provenance.
type component struct {
	Type         record.ComponentType
	Manufacturer string
	Model        string
	Virtual      *bool
	Product      string
	Version      string
	Edition      string
	Build        string
	CPE          string
	ProductID    string
	Release      string
	Backported   *bool
	Path         string
	Port         int
	Protocol     record.Protocol
	Package      *record.Package
	Detected     string
	Candidates   []string
	Confidence   *int
}

func (c *component) record(hostname, ip, observed string) record.Component {
	rec := record.Component{
		Kind:         record.KindComponent,
		Type:         c.Type,
		Hostname:     hostname,
		IP:           ip,
		Manufacturer: c.Manufacturer,
		Model:        c.Model,
		Virtual:      c.Virtual,
		Product:      c.Product,
		Version:      c.Version,
		Edition:      c.Edition,
		Build:        c.Build,
		CPE:          c.CPE,
		ProductID:    c.ProductID,
		Release:      c.Release,
		Backported:   c.Backported,
		Path:         c.Path,
		Port:         c.Port,
		Protocol:     c.Protocol,
		Package:      c.Package,
		Detected:     c.Detected,
		Candidates:   c.Candidates,
		Confidence:   c.Confidence,
		Scanner:      scanner,
		ObservedAt:   observed,
	}
	if !protocolOK(string(rec.Protocol)) {
		// The shared kinds name only tcp and udp. A place at an sctp port
		// would lose its protocol, so it is omitted rather than guessed.
		rec.Protocol = ""
		rec.Port = 0
	}
	if rec.Port < 1 || rec.Port > 65535 {
		rec.Port = 0
		rec.Protocol = ""
	}
	return rec
}

func boolPointer(v bool) *bool {
	if !v {
		return nil
	}
	return &v
}

func intPointer(v int) *int {
	if v == 0 {
		return nil
	}
	return &v
}
