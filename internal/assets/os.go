package assets

import (
	"regexp"
	"strings"

	"github.com/astr4liteEx/chainkit/record"
)

// system is an operating system's name taken apart.
type system struct {
	product, version, edition, build string
}

// An osPattern recognises one family in a scanner's wording. Its groups are
// the version and what follows it.
type osPattern struct {
	product string
	re      *regexp.Regexp
}

// osPatterns come in order: a longer name before one it starts with.
var osPatterns = []osPattern{
	{"Debian", regexp.MustCompile(`(?i)\bDebian(?: GNU/Linux)?(?: release)? (\d+(?:\.\d+)*)`)},
	{"Ubuntu", regexp.MustCompile(`(?i)\bUbuntu(?: Linux)? (\d+\.\d+(?:\.\d+)?)`)},
	{"CentOS Stream", regexp.MustCompile(`(?i)\bCentOS Stream(?: release)? (\d+)`)},
	{"CentOS", regexp.MustCompile(`(?i)\bCentOS(?: Linux)?(?: release)? (\d+(?:\.\d+)*)`)},
	{"Red Hat Enterprise Linux", regexp.MustCompile(`(?i)\b(?:Red Hat Enterprise Linux|RHEL)(?: \w+)??(?: release)? (\d+(?:\.\d+)*)`)},
	{"Rocky Linux", regexp.MustCompile(`(?i)\bRocky Linux(?: release)? (\d+(?:\.\d+)*)`)},
	{"AlmaLinux", regexp.MustCompile(`(?i)\bAlma ?Linux(?: release)? (\d+(?:\.\d+)*)`)},
	{"Oracle Linux", regexp.MustCompile(`(?i)\bOracle Linux(?: Server)?(?: release)? (\d+(?:\.\d+)*)`)},
	{"Amazon Linux", regexp.MustCompile(`(?i)\bAmazon Linux(?: AMI)?(?: release)? (2023|2|20\d\d\.\d\d)\b`)},
	{"Fedora", regexp.MustCompile(`(?i)\bFedora(?: Linux)?(?: release)? (\d+)`)},
	{"Alpine Linux", regexp.MustCompile(`(?i)\bAlpine Linux v?(\d+\.\d+(?:\.\d+)?)`)},
	{"SUSE Linux Enterprise Server", regexp.MustCompile(`(?i)\bSUSE Linux Enterprise Server (\d+(?:[ -]SP ?\d+|\.\d+)?)`)},
	{"FreeBSD", regexp.MustCompile(`(?i)\bFreeBSD (\d+\.\d+)`)},
	{"VMware ESXi", regexp.MustCompile(`(?i)\bVMware ESXi (\d+(?:\.\d+)*)(?: build-(\d+))?`)},
	{"macOS", regexp.MustCompile(`(?i)\b(?:Mac OS X|macOS)(?: Server)? (\d+(?:\.\d+)*)`)},
	{"Palo Alto Networks PAN-OS", regexp.MustCompile(`(?i)\bPAN-OS (\d+\.\d+\S*)`)},
	{"Fortinet FortiOS", regexp.MustCompile(`(?i)\bFortiOS v?(\d+\.\d+\S*)`)},
	{"Cisco IOS XE", regexp.MustCompile(`(?i)\bCisco IOS[ -]XE\D*(\d+\.\d+\S*)`)},
	{"Cisco IOS", regexp.MustCompile(`(?i)\bCisco IOS(?: Software)?(?:,? Version)? (\d+\.\d+\S*)`)},
}

var (
	windowsServer = regexp.MustCompile(`(?i)\bWindows Server,?(?: version)? (\d{4}(?: R2)?)\b(.*)$`)
	windows2000   = regexp.MustCompile(`(?i)\bWindows 2000 Server\b(.*)$`)
	windowsClient = regexp.MustCompile(`(?i)\bWindows (11|10|8\.1|8|7|Vista|XP)\b(.*)$`)
	servicePack   = regexp.MustCompile(`(?i)\b(?:Service Pack|SP) ?(\d+)`)
	buildNumber   = regexp.MustCompile(`(?i)\bBuild (\d{4,})`)
	notEdition    = regexp.MustCompile(`(?i)\((?:R|TM|C|English|\w+ bit|x64|x86)\)|\b(?:Service Pack|SP) ?\d+|\bBuild \d+|\bR2\b|[,()]`)
	trailing      = regexp.MustCompile(`^(.*\D)\s+(\d+(?:\.\d+)+\S*)$`)
)

// readSystem takes an operating system's name apart. What it does not
// recognise stays the product's name whole, with no version.
func readSystem(name string) system {
	name = strings.TrimSpace(strings.NewReplacer("(R) ", "", "(TM) ", "", "® ", "").Replace(name))
	windows := func(product, version, rest string) system {
		if m := servicePack.FindStringSubmatch(rest); m != nil {
			version += " SP" + m[1]
		}
		s := system{product: product, version: version, edition: strings.Join(strings.Fields(notEdition.ReplaceAllString(rest, " ")), " ")}
		if m := buildNumber.FindStringSubmatch(rest); m != nil {
			s.build = "10.0." + m[1]
		}
		return s
	}
	if m := windowsServer.FindStringSubmatch(name); m != nil {
		return windows("Microsoft Windows Server", strings.ToUpper(m[1]), m[2])
	}
	if m := windows2000.FindStringSubmatch(name); m != nil {
		return windows("Microsoft Windows Server", "2000", m[1])
	}
	if m := windowsClient.FindStringSubmatch(name); m != nil {
		return windows("Microsoft Windows", m[1], m[2])
	}
	for _, p := range osPatterns {
		if m := p.re.FindStringSubmatch(name); m != nil {
			s := system{product: p.product, version: strings.TrimRight(m[1], ",;)")}
			if len(m) > 2 {
				s.build = m[2]
			}
			return s
		}
	}
	// "Linux Kernel 5.10", "AIX 7.2": the version is the number at the end.
	if m := trailing.FindStringSubmatch(name); m != nil && !strings.Contains(name, " on ") {
		return system{product: m[1], version: m[2]}
	}
	return system{product: name}
}

// agree merges the systems a fingerprint leaves open. They agree when only
// the edition or build differs, which is then not known.
func agree(names []string) (system, bool) {
	first := readSystem(names[0])
	for _, name := range names[1:] {
		s := readSystem(name)
		if s.product != first.product || s.version != first.version || s.version == "" {
			return system{}, false
		}
		if s.edition != first.edition {
			first.edition = ""
		}
		if s.build != first.build {
			first.build = ""
		}
	}
	return first, true
}

// deviceTypes maps what Nessus calls a device to a host type. General
// purpose computers are told apart by their operating system.
var deviceTypes = map[string]string{
	"router": "network-device", "switch": "network-device", "firewall": "network-device", "load-balancer": "network-device",
	"wireless-access-point": "network-device", "vpn": "network-device", "packet-shaper": "network-device", "ips": "network-device",
	"printer": "printer", "print-server": "printer", "hypervisor": "server", "mobile": "mobile",
	"webcam": "embedded", "camera": "embedded", "embedded": "embedded", "scada": "embedded", "pbx": "embedded", "voip": "embedded",
}

// assetType says what a host is, or "" when the scan does not.
func assetType(device string, s system) string {
	device = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(device)), " ", "-")
	if t := deviceTypes[device]; t != "" {
		return t
	}
	name := strings.ToLower(s.product)
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(name, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("cisco ios", "pan-os", "fortios", "junos", "arubaos", "routeros", "cisco asa", "nx-os", "big-ip"):
		return "network-device"
	case has("windows server", "esxi", "linux enterprise server"):
		return "server"
	case s.product == "Microsoft Windows" || s.product == "macOS":
		return "workstation"
	}
	// A Linux or BSD host can be either, so a person says.
	return ""
}

// osRecord is the operating system a host's results add up to.
func (h *host) osRecord(hostname, ip, observed string) *record.Component {
	names := h.osNames
	var c *component
	var s system
	known := false
	if len(names) > 0 {
		c = &component{Type: record.ComponentOS, Detected: strings.Join(names, "; "), Confidence: intPointer(h.osConfidence)}
		if s, known = agree(names); !known {
			c.Candidates = sortedStrings(names)
		}
	} else {
		c = &component{Type: record.ComponentOS, Confidence: intPointer(h.osConfidence)}
	}
	// The names that say no more than "Windows" or "Linux" add nothing to a
	// system already known by name, and are too little to know it by.
	var specific []titledName
	for _, n := range h.cpes {
		if n.name.Part == "o" && n.name.Key() != "o:microsoft:windows" && n.name.Key() != "o:linux:linux_kernel" {
			specific = append(specific, n)
		}
	}
	if len(specific) == 1 {
		n := specific[0]
		if !known && len(names) == 0 {
			s, known = system{product: n.title()}, true
		}
		if known {
			c.CPE = n.name.String()
			if s.version == "" && !n.name.Qualified() {
				s.version = n.name.Version
			}
		}
	}
	if known {
		c.Product, c.Version, c.Edition, c.Build = s.product, s.version, s.edition, s.build
		if c.Build == "" && strings.HasPrefix(c.Product, "Microsoft Windows") {
			c.Build = h.windowsBuild
		}
	}
	// The shared component kind needs at least one identity member. An
	// inconclusive fingerprint has candidates but no product, so it cannot
	// be a component; the caller warns rather than inventing a product.
	if c.Product == "" {
		return nil
	}
	rec := c.record(hostname, ip, observed)
	return &rec
}
