package assets

import (
	"cmp"
	"slices"
	"strings"
	"unicode"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/chainkit/cpe"
	"github.com/astr4liteEx/scanparse/internal/nessus"
	"github.com/astr4liteEx/scanparse/internal/vers"
)

// install is one installation as one or more results report it.
type install struct {
	name       cpe.Name // zero when no result names the product
	title      string
	version    string
	path       string
	at         endpoint // zero when it is not known by a port
	backported bool
}

// oneProduct is the product a result is about, when it is about one: an
// application if it names one, or else a system or device.
func oneProduct(names []string) (cpe.Name, bool) {
	var apps, others []cpe.Name
	for _, s := range names {
		n, ok := cpe.Parse(s)
		if !ok || !n.Specific() {
			continue
		}
		list := &others
		if n.Part == "a" {
			list = &apps
		}
		if !slices.ContainsFunc(*list, func(have cpe.Name) bool { return have.Key() == n.Key() }) {
			*list = append(*list, n)
		}
	}
	for _, list := range [][]cpe.Name{apps, others} {
		if len(list) > 0 {
			return list[0], len(list) == 1
		}
	}
	return cpe.Name{}, false
}

// where is the installation a block describes. Windows checks go through
// the file sharing port, which says nothing about the software's own.
func where(r *nessus.ReportItem, b block) (path string, at endpoint) {
	path = b.first("path", "install path", "installation path", "file", "url")
	local := element(r, "plugin_type") == "local" || r.SvcName == "cifs"
	if r.Port > 0 && !local {
		at = endpoint{int(r.Port), strings.ToLower(r.Protocol)}
	}
	return path, at
}

// detection reads an informational result that says what is installed: one
// about a single product that gives its version or where it is.
func (h *host) detection(r *nessus.ReportItem) {
	name, ok := oneProduct(elementValues(r, "cpe"))
	if !ok {
		return
	}
	found := false
	for _, b := range blocks(outputOf(r)) {
		path, at := where(r, b)
		version := b.first("version", "installed version", "product version")
		if version == "" && path == "" && b["version"] == "" {
			continue
		}
		found = true
		in := &install{
			name: name, title: b.first("product"), version: cleanVersion(version), path: path, at: at,
			backported: b["backported"] == "1",
		}
		if in.backported {
			// Nessus then reports a version such as 2.4.99, to keep its own
			// checks quiet. The banner has the real one.
			in.version = ""
			if m := banner.FindStringSubmatch(b["source"]); m != nil {
				in.version = m[1]
			}
		}
		h.addDetection(in, b)
	}
	if !found && strings.EqualFold(element(r, "asset_inventory"), "true") {
		_, at := where(r, nil)
		h.addDetection(&install{name: name, at: at}, nil)
	}
}

func (h *host) addDetection(in *install, b block) {
	if in.name.Part == "a" {
		h.installs = append(h.installs, in)
		return
	}
	// A device's own detection gives its firmware, and often its model.
	if in.name.Part == "o" {
		n := in.name
		n.Version = in.version
		h.cpes = append(h.cpes, titledName{n, in.title})
	}
	model := b.first("model")
	if model == "" && in.name.Part == "h" {
		model = strings.ReplaceAll(in.name.Product, "_", " ")
	}
	if model != "" {
		h.addHardware(hardware{manufacturer: strings.ReplaceAll(in.name.Vendor, "_", " "), model: model})
	}
}

// software adds up the installations. The same one is often reported by its
// own detection, in the host's list of CPEs and in Windows' list of
// programs. Only reports that cannot be about two installations are joined:
// each port and each path stays apart.
func (h *host) software(hostname, ip, observed string) []record.Record {
	var all []*install
	add := func(in *install) {
		same := func(have *install) bool {
			return have.name.Key() == in.name.Key() && have.path == in.path && have.at == in.at &&
				(have.version == in.version || vers.Equal(have.version, in.version))
		}
		if i := slices.IndexFunc(all, same); i >= 0 {
			all[i].backported = all[i].backported || in.backported
			return
		}
		all = append(all, in)
	}
	for _, in := range h.installs {
		c := *in
		for _, n := range h.cpes {
			// 2.4.58.0 is how Windows writes 2.4.58, which is how everyone
			// else does.
			if n.name.Key() == c.name.Key() && vers.Equal(n.name.Version, c.version) {
				c.version = n.name.Version
			}
		}
		add(&c)
	}
	for _, cl := range h.claims {
		if cl.version != "" && !slices.ContainsFunc(all, cl.about) {
			add(&install{name: cl.name, version: cl.version, path: cl.path, at: cl.at})
		}
	}
	for _, n := range h.cpes {
		if n.name.Part != "a" {
			continue
		}
		in := &install{name: n.name, version: n.name.Version}
		if strings.HasSuffix(in.version, ".99") {
			in.version, in.backported = "", true
		}
		covered := func(have *install) bool {
			return have.name.Key() == in.name.Key() && (in.version == "" || have.backported ||
				vers.Equal(have.version, in.version) || vers.Equal(have.version, in.name.VersionWithUpdate()))
		}
		if slices.ContainsFunc(all, covered) {
			continue
		}
		// A detection that could not tell the version is this one's.
		blank := func(have *install) bool { return have.name.Key() == in.name.Key() && have.version == "" }
		if i := slices.IndexFunc(all, blank); i >= 0 {
			all[i].version = in.version
			continue
		}
		add(in)
	}
	for _, p := range h.programs {
		listed := func(have *install) bool { return vers.Equal(have.version, p.version) && sameProgram(p.name, have.name) }
		if i := slices.IndexFunc(all, listed); i >= 0 {
			continue
		}
		add(&install{title: p.name, version: p.version})
	}
	var out []*component
	for _, in := range all {
		c := &component{
			Type: record.ComponentSoftware, Product: in.title, Version: in.version, Path: in.path,
			Port: in.at.port, Protocol: record.Protocol(in.at.protocol),
			Backported: boolPointer(in.backported || in.at.port > 0 && h.backported[in.at]),
		}
		// A version with a distribution's mark is that distribution's build.
		if _, ok := vers.Upstream(in.version); ok {
			c.Backported = boolPointer(true)
		}
		if in.name.Product != "" {
			c.CPE = in.name.String()
			if c.Product == "" {
				c.Product = h.title(in.name)
			}
		}
		out = append(out, c)
	}
	for _, p := range h.packages {
		if p.name != "" {
			out = append(out, &component{
				Type: record.ComponentSoftware, Product: p.name, Version: p.version,
				Package: &record.Package{Manager: h.manager, Architecture: p.architecture},
			})
		}
	}
	slices.SortStableFunc(out, compareComponents)
	records := make([]record.Record, 0, len(out))
	for _, c := range out {
		records = append(records, c.record(hostname, ip, observed))
	}
	return records
}

// title is what the scan calls a product.
func (h *host) title(n cpe.Name) string {
	t := titledName{name: n}
	for _, have := range h.cpes {
		if have.name.Key() == n.Key() && have.text != "" {
			return have.title()
		}
	}
	return t.title()
}

// sameProgram reports whether a name in Windows' list is the product a CPE
// names: it has every word of the product, and the vendor's name unless the
// product's is telling enough alone.
func sameProgram(program string, n cpe.Name) bool {
	if n.Product == "" {
		return false
	}
	words := func(s string) []string {
		return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	}
	have := words(program)
	all := func(want []string) bool {
		return len(want) > 0 && !slices.ContainsFunc(want, func(w string) bool { return !slices.Contains(have, w) })
	}
	product := words(n.Product)
	return all(product) && (len(product) > 1 || all(words(n.Vendor)))
}

// claim is what Nessus says is wrong with something installed. For component
// extraction only the product, version, path and place are needed; the full
// claim remains the observation stream's business.
type claim struct {
	name    cpe.Name
	version string
	path    string
	at      endpoint
}

// about reports whether the claim is about an installation.
func (cl *claim) about(in *install) bool {
	if cl.name.Key() != in.name.Key() {
		return false
	}
	if cl.version != "" && !vers.Equal(cl.version, in.version) {
		return false
	}
	if cl.path != "" && in.path != "" {
		return samePath(cl.path, in.path)
	}
	if cl.at.port > 0 && in.at.port > 0 {
		return cl.at == in.at
	}
	// One of them does not say where, so the version has to tell.
	return cl.version != ""
}

func samePath(a, b string) bool {
	trim := func(s string) string { return strings.TrimRight(s, `/\`) }
	if strings.Contains(a, `\`) {
		return strings.EqualFold(trim(a), trim(b))
	}
	return trim(a) == trim(b)
}

// claim reads a finding. Only what it says about a version or about support
// is kept; the rest of a finding is the scan's and the report's business.
func (h *host) claim(r *nessus.ReportItem) {
	var distro cpe.Name
	for _, s := range elementValues(r, "cpe") {
		// p-cpe names a package of a distribution, not a product.
		if rest, ok := strings.CutPrefix(s, "p-cpe:/a:"); ok && distro.Product == "" {
			distro, _ = cpe.Parse("cpe:/o:" + rest)
			distro.Version, distro.Qualifiers = "", nil
		}
	}
	name, ok := oneProduct(elementValues(r, "cpe"))
	if distro.Product != "" {
		name, ok = distro, true
	}
	if !ok || name.Part == "h" {
		return
	}
	name.Version = ""
	if !unsupported(r) && informational(r) {
		return
	}
	if name.Part == "o" && !unsupported(r) {
		// A system has one version and no place, and a finding without a
		// fix is not about its version.
		return
	}
	found := false
	for _, b := range blocks(outputOf(r)) {
		version := cleanVersion(b.first("installed version", "remote version", "version"))
		if version == "" {
			continue
		}
		found = true
		path, at := where(r, b)
		h.addClaim(&claim{name: name, version: version, path: path, at: at})
	}
	if !found {
		_, at := where(r, nil)
		h.addClaim(&claim{name: name, at: at})
	}
}

func (h *host) addClaim(cl *claim) {
	same := func(have *claim) bool {
		return have.name.Key() == cl.name.Key() && have.path == cl.path && have.at == cl.at &&
			(have.version == cl.version || vers.Equal(have.version, cl.version))
	}
	if slices.ContainsFunc(h.claims, same) {
		return
	}
	h.claims = append(h.claims, cl)
}

// compareComponents puts a host's components in an order that does not
// depend on the order of its results.
func compareComponents(a, b *component) int {
	return cmp.Or(
		cmp.Compare(a.Type, b.Type),
		cmp.Compare(strings.ToLower(a.Product), strings.ToLower(b.Product)),
		cmp.Compare(strings.ToLower(a.Manufacturer), strings.ToLower(b.Manufacturer)),
		cmp.Compare(strings.ToLower(a.Model), strings.ToLower(b.Model)),
		cmp.Compare(a.Version, b.Version),
		cmp.Compare(a.Path, b.Path), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Protocol, b.Protocol),
		cmp.Compare(a.ProductID, b.ProductID), cmp.Compare(a.CPE, b.CPE),
	)
}
