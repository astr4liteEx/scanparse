package assets

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/astr4liteEx/chainkit/record"
)

// Most Nessus plugins write what they found as blocks of "Key : value"
// lines, one block per installation:
//
//	Nessus detected 2 installs of Example:
//
//	  Path    : C:\Program Files\Example
//	  Version : 1.2.3
//
//	  Path    : D:\Example
//	  Version : 1.3.0
var keyLine = regexp.MustCompile(`^\s*(?:[-+]\s+)?([A-Za-z][A-Za-z0-9 ./()#_'-]{0,48}?)\s*:\s+(\S.*?)\s*$`)

// block is one group of keys, in lower case, and their values.
type block map[string]string

// blocks splits plugin output at blank lines, and where a key that names an
// installation comes round again without one.
func blocks(output string) []block {
	var out []block
	cur := block{}
	end := func() {
		if len(cur) > 0 {
			out = append(out, cur)
			cur = block{}
		}
	}
	for line := range strings.Lines(output) {
		if strings.TrimSpace(line) == "" {
			end()
			continue
		}
		m := keyLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key := strings.ToLower(m[1])
		if _, again := cur[key]; again {
			end()
		}
		cur[key] = m[2]
	}
	end()
	return out
}

// first is the value of the first key the block has, or "". A scanner that
// says "unknown" has said nothing.
func (b block) first(keys ...string) string {
	for _, k := range keys {
		switch v := b[k]; strings.ToLower(v) {
		case "", "unknown", "n/a", "none", "not specified":
		default:
			return v
		}
	}
	return ""
}

var (
	// annotated is a version with a remark after it, as 2.4.6 (CentOS).
	annotated = regexp.MustCompile(`^(\S*\d\S*)\s+\(.*\)$`)
	// banner is a version in a server's own words, as Apache/2.4.7 (Ubuntu).
	banner = regexp.MustCompile(`[/_ ]v?(\d+(?:\.\d+)+[A-Za-z0-9]*)`)
)

// cleanVersion is a reported version without the remarks around it.
func cleanVersion(v string) string {
	v = strings.TrimSpace(v)
	if m := annotated.FindStringSubmatch(v); m != nil {
		v = m[1]
	}
	if len(v) > 100 || !strings.ContainsAny(v, "0123456789") {
		return ""
	}
	return strings.TrimRight(v, ".")
}

// day reads the dates plugins write. It is "" for anything else.
func day(s string) string {
	for _, layout := range []string{"January 2, 2006", "Jan 2, 2006", "2006-01-02", "2006/01/02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.Format(time.DateOnly)
		}
	}
	return ""
}

// program is one line of an installed software list.
type program struct {
	name, version, architecture string
}

// windowsProgram is a line of plugin 20811: the name, then bracketed facts
// after two spaces.
//
//	Example Application  [version 2.3.4]  [installed on 2026/01/15]
var windowsProgram = regexp.MustCompile(`^(\S.*?)(?:\s{2,}\[version ([^\]]+)\])?(?:\s{2,}\[installed on [^\]]+\])?\s*$`)

// windowsPrograms reads the first list of plugin 20811. The second is the
// updates, which are not software of their own.
func windowsPrograms(output string) []program {
	var out []program
	listing := false
	for line := range strings.Lines(output) {
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "The following ") && strings.HasSuffix(strings.TrimSpace(line), ":") {
			listing = strings.Contains(line, "software")
			continue
		}
		if m := windowsProgram.FindStringSubmatch(line); listing && m != nil {
			out = append(out, program{name: m[1], version: cleanVersion(m[2])})
		}
	}
	return out
}

var (
	// dpkgLine is a line of `dpkg -l`: ii  acl  2.3.1-1  amd64  access …
	dpkgLine = regexp.MustCompile(`^\s*ii\s+(\S+)\s+(\S+)\s+(\S+)(?:\s|$)`)
	// rpmLine is a package's name-version-release, then |epoch and perhaps
	// when it was installed: acl-2.2.51-15.el7|(none)  Fri 10 Nov 2017 …
	rpmLine = regexp.MustCompile(`^\s*(\S+)-([^-\s|]+-[^-\s|]+)\|(\(none\)|\d+)(?:\s|$)`)
)

// packages reads plugin 22869's list, and says what manages it. Other
// systems' lists have no form this knows, and give nothing.
func packages(output string) (manager string, out []program) {
	for line := range strings.Lines(output) {
		if m := dpkgLine.FindStringSubmatch(line); m != nil {
			manager = "dpkg"
			name, arch, _ := strings.Cut(m[1], ":")
			if arch == "" {
				arch = m[3]
			}
			out = append(out, program{name: name, version: m[2], architecture: arch})
		} else if m := rpmLine.FindStringSubmatch(line); m != nil {
			manager = "rpm"
			version := m[2]
			if m[3] != "(none)" && m[3] != "0" {
				version = m[3] + ":" + version
			}
			out = append(out, program{name: m[1], version: version})
		}
	}
	return manager, out
}

// cpeLine is a line of plugin 45590, or a cpe host property: a name and
// perhaps its title.
//
//	cpe:/a:openbsd:openssh:7.4 -> OpenBSD OpenSSH
var cpeLine = regexp.MustCompile(`(?:^|\s)((?:x-)?cpe:/[aoh]:\S+)(?:\s+->\s+(\S.*?))?\s*$`)

type titledCPE struct{ name, title string }

func cpeLines(text string) []titledCPE {
	var out []titledCPE
	for line := range strings.Lines(text) {
		if m := cpeLine.FindStringSubmatch(line); m != nil {
			out = append(out, titledCPE{m[1], m[2]})
		}
	}
	return out
}

// hardware is a make and model.
type hardware struct {
	manufacturer, model string
	virtual             bool
}

// notModels are what boards say when nobody filled the model in.
var notModels = []string{
	"system product name", "system manufacturer", "system name", "product name", "to be filled by o.e.m.", "to be filled by o.e.m",
	"default string", "not applicable", "not available", "o.e.m.", "oem", "invalid", "undefined", "empty", "x.x", "0",
}

// virtualMarks are what virtual machines' boards say.
var virtualMarks = []string{
	"vmware", "virtual machine", "virtualbox", "innotek", "qemu", "kvm", "xen", "hvm domu", "bochs", "parallels", "amazon ec2",
	"google compute engine", "standard pc (", "openstack", "ovirt", "rhev", "ahv", "bhyve", "alibaba cloud", "droplet",
}

// readHardware reads the make and model, and nothing else, from the plugins
// that report it. The same output holds serial numbers and UUIDs, which are
// not read at all.
func readHardware(output string) (hardware, bool) {
	for _, b := range blocks(output) {
		hw := hardware{
			manufacturer: b.first("computer manufacturer", "manufacturer", "vendor"),
			model:        b.first("computer model", "product name", "name", "model"),
		}
		if hw.model == "" || slices.Contains(notModels, strings.ToLower(hw.model)) {
			continue
		}
		if slices.Contains(notModels, strings.ToLower(hw.manufacturer)) {
			hw.manufacturer = ""
		}
		all := strings.ToLower(hw.manufacturer + " " + hw.model)
		hw.virtual = slices.ContainsFunc(virtualMarks, func(mark string) bool { return strings.Contains(all, mark) })
		return hw, true
	}
	return hardware{}, false
}

// record is the hardware as a shared component. virtual is kept only when
// the scan says so; an ordinary machine does not need a false member.
func (hw hardware) record(hostname, ip, observed string) record.Component {
	c := component{
		Type: record.ComponentHardware, Manufacturer: hw.manufacturer, Model: hw.model,
		Virtual: boolPointer(hw.virtual),
	}
	return c.record(hostname, ip, observed)
}
