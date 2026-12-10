// Package nmap reads nmap XML and maps it to chainkit's shared records.
//
// It is a parser for one scanner, alongside internal/nessus. It knows nothing
// about scanparse's commands, identity or diff/merge; it only turns nmap's XML
// into hosts, services, operating systems and NSE script observations.
package nmap

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Scanner is the scanner name every record carries.
const Scanner = "nmap"

// Address is one nmap <address>: an IP address or a MAC.
type Address struct {
	Addr   string
	Type   string // ipv4, ipv6, mac
	Vendor string // MAC vendor, when nmap knows it
}

// Hostname is one nmap <hostname>.
type Hostname struct {
	Name string
	Type string // PTR, user, ...
}

// Service is one nmap <service>.
type Service struct {
	Name    string
	Product string
	Version string
}

// Script is one NSE <script>, host-level or inside a port.
type Script struct {
	ID     string
	Output string
}

// Port is one nmap <port>. A port is kept even when it is filtered, because
// a script on it is still an observation; only an open tcp/udp port becomes
// a shared service.
type Port struct {
	Port     uint16
	Protocol string
	State    string
	Service  *Service
	Scripts  []Script
}

// OSClass is one nmap <osclass>.
type OSClass struct {
	Type     string
	Vendor   string
	OSFamily string
	OSGen    string
	Accuracy int
	CPEs     []string
}

// OSMatch is one nmap <osmatch>.
type OSMatch struct {
	Name     string
	Accuracy int
	Classes  []OSClass
}

// Host is one nmap <host>, ready to be mapped to shared records.
type Host struct {
	Line int

	State     string
	Addresses []Address
	Hostnames []Hostname
	Ports     []Port
	OSMatches []OSMatch
	Scripts   []Script

	Started time.Time
	Ended   time.Time

	// Warnings are non-fatal mapping problems found while finishing the
	// host. The command emits them as warning problem records.
	Warnings []string

	warned map[string]bool
}

// warn records a mapping warning once, so inspecting a host twice does not
// duplicate its problem records.
func (h *Host) warn(msg string) {
	if h.warned == nil {
		h.warned = map[string]bool{}
	}
	if h.warned[msg] {
		return
	}
	h.warned[msg] = true
	h.Warnings = append(h.Warnings, msg)
}

// ipAddrs returns the host's IP addresses, sorted and deduplicated.
func (h *Host) ipAddrs() []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range h.Addresses {
		if a.Addr == "" || (a.Type != "ipv4" && a.Type != "ipv6") {
			continue
		}
		addr, err := netip.ParseAddr(a.Addr)
		if err != nil {
			continue
		}
		s := addr.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := netip.ParseAddr(out[i])
		b, _ := netip.ParseAddr(out[j])
		return a.Compare(b) < 0
	})
	return out
}

// macs returns the host's MAC addresses, sorted and deduplicated.
func (h *Host) macs() []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range h.Addresses {
		if a.Type != "mac" || a.Addr == "" {
			continue
		}
		s := strings.ToLower(a.Addr)
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, a.Addr)
	}
	sort.Strings(out)
	return out
}

// names returns the host's names, dotted names first, deduplicated by case
// and without IP addresses or blank names.
func (h *Host) names() []string {
	var all []string
	seen := map[string]bool{}
	for _, n := range h.Hostnames {
		name := strings.TrimSuffix(strings.TrimSpace(n.Name), ".")
		if name == "" || strings.ContainsAny(name, " \t") {
			continue
		}
		if _, err := netip.ParseAddr(name); err == nil {
			continue
		}
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		all = append(all, name)
	}
	// A dotted name is the useful identity; then sort so the result does
	// not depend on the order nmap listed the names in.
	sort.Slice(all, func(i, j int) bool {
		di, dj := strings.Contains(all[i], "."), strings.Contains(all[j], ".")
		if di != dj {
			return di
		}
		li, lj := strings.ToLower(all[i]), strings.ToLower(all[j])
		if li != lj {
			return li < lj
		}
		return all[i] < all[j]
	})
	return all
}

// HostnameValue is the host's best name, or "" when it has none.
func (h *Host) HostnameValue() string {
	if names := h.names(); len(names) > 0 {
		return names[0]
	}
	return ""
}

// Aliases are the host's other names, sorted.
func (h *Host) Aliases() []string {
	names := h.names()
	if len(names) <= 1 {
		return nil
	}
	aliases := append([]string(nil), names[1:]...)
	sort.Strings(aliases)
	return aliases
}

// BestName is what an observation calls the target: the best name, else the
// first IP, else the first MAC.
func (h *Host) BestName() string {
	if name := h.HostnameValue(); name != "" {
		return name
	}
	if ips := h.ipAddrs(); len(ips) > 0 {
		return ips[0]
	}
	if macs := h.macs(); len(macs) > 0 {
		return macs[0]
	}
	return ""
}

// PrimaryIP is the first IP address, or "".
func (h *Host) PrimaryIP() string {
	if ips := h.ipAddrs(); len(ips) > 0 {
		return ips[0]
	}
	return ""
}

// ObservedAt is the end time, else the start time, as RFC 3339 UTC.
func (h *Host) ObservedAt() string {
	t := h.Ended
	if t.IsZero() {
		t = h.Started
	}
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// linkable reports whether components and services can name the host.
func (h *Host) linkable() bool {
	return h.HostnameValue() != "" || h.PrimaryIP() != ""
}

// hostType maps the unambiguous nmap OS class types to the shared host type,
// using the same best fingerprint the OS component comes from.
func (h *Host) hostType() string {
	m := h.osMatch()
	if m == nil {
		return ""
	}
	for _, c := range m.Classes {
		switch strings.ToLower(strings.TrimSpace(c.Type)) {
		case "router", "switch", "firewall", "wap":
			return "network-device"
		case "printer":
			return "printer"
		case "phone":
			return "mobile"
		case "embedded":
			return "embedded"
		}
	}
	return ""
}

// osMatch picks the most accurate fingerprint, then the first by name, so
// the choice does not depend on XML order for ties.
func (h *Host) osMatch() *OSMatch {
	if len(h.OSMatches) == 0 {
		return nil
	}
	best := 0
	for i := 1; i < len(h.OSMatches); i++ {
		a, b := h.OSMatches[i], h.OSMatches[best]
		if a.Accuracy > b.Accuracy || a.Accuracy == b.Accuracy && a.Name < b.Name {
			best = i
		}
	}
	return &h.OSMatches[best]
}

// osClass picks the first class that can identify an OS component.
func (m *OSMatch) osClass() *OSClass {
	for i := range m.Classes {
		c := &m.Classes[i]
		if c.OSFamily != "" || len(c.CPEs) > 0 {
			return c
		}
	}
	if len(m.Classes) > 0 {
		return &m.Classes[0]
	}
	return nil
}

func epoch(s string) time.Time {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}
	}
	return time.Unix(n, 0)
}
