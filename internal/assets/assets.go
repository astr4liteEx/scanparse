// Package assets works out what one Nessus scan says about each host: its
// names and addresses, operating system, hardware, software and services.
// It emits chainkit's shared host, component and service kinds, with a stable
// identity and a deterministic order, from the same mapping the inventory
// snapshot used. Scanner claims stay observations; they are read only when
// they are the only record of an installed version.
package assets

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/chainkit/cpe"
	"github.com/astr4liteEx/scanparse/internal/nessus"
)

// The Nessus plugins that are read for what they alone report.
const (
	pluginOS               = 11936
	pluginScanInfo         = 19506
	pluginWindowsSoftware  = 20811
	pluginPackages         = 22869
	pluginServiceDetection = 22964
	pluginHardwareWMI      = 24270
	pluginHardwareDMI      = 35351
	pluginCPE              = 45590
	pluginHardwareProduct  = 48337
	pluginWindowsVersion   = 48942
	pluginDeviceType       = 54615
)

// backportPlugins report that the server on a port gets its fixes without a
// new version number: FTP, SSH, HTTP and PHP.
var backportPlugins = []int{39519, 39520, 39521, 84574}

// scanner is the name every emitted record carries.
const scanner = "nessus"

// Collector adds up one scan. Results and hosts may come in any order, and a
// repeated ReportHost is merged by its address first, then its names.
type Collector struct {
	// Packages keeps the Linux package lists too.
	Packages bool

	file string
	name string

	hosts    []*host
	byIP     map[string]*host
	byFQDN   map[string]*host
	byName   map[string]*host
	current  *host
	results  int
	outputs  int
	warnings []string
}

// New starts a collector for one scan file.
func New(file string) *Collector {
	return &Collector{
		file:   file,
		byIP:   map[string]*host{},
		byFQDN: map[string]*host{},
		byName: map[string]*host{},
	}
}

// SetReport records the Report's name attribute, when it has one.
func (c *Collector) SetReport(name *string) {
	if name != nil {
		c.name = *name
	}
}

type hostRef struct {
	name string
	ip   string
	fqdn string
}

// host is one ReportHost while its records come in.
type host struct {
	c            *Collector
	ref          hostRef
	names        []string
	macs         []string
	started      time.Time
	ended        time.Time
	credentialed bool
	device       string
	osNames      []string
	osConfidence int
	windowsBuild string
	hardware     *hardware
	cpes         []titledName
	installs     []*install
	programs     []program
	manager      string
	packages     []program
	services     map[endpoint]map[string]int
	detected     map[endpoint]string
	backported   map[endpoint]bool
	claims       []*claim
	results      int
	withOutput   int
	warnedNoLink bool
}

type endpoint struct {
	port     int
	protocol string
}

type titledName struct {
	name cpe.Name
	text string
}

// title is a name for people: the scanner's, or the CPE's words.
func (n titledName) title() string {
	title := strings.TrimSpace(n.text)
	if n.name.Version != "" {
		title = strings.TrimSpace(strings.TrimSuffix(title, n.name.Version))
	}
	if title != "" {
		return title
	}
	product := strings.ReplaceAll(n.name.Product, "_", " ")
	vendor := strings.ReplaceAll(n.name.Vendor, "_", " ")
	if strings.HasPrefix(product, vendor) || vendor == product {
		return product
	}
	return vendor + " " + product
}

// maxRecords bounds what one scan holds in memory.
const maxRecords = 5_000_000

// AddHost starts or continues one ReportHost. It returns an error for a host
// with no identity at all, or for one name that points at two addresses in
// one scan: that is two hosts under one name, and there is no safe merge.
// The caller reports the problem and carries on with the next host.
func (c *Collector) AddHost(h *nessus.Host) error {
	ref := hostRef{name: h.Name, ip: stringValue(h.IP()), fqdn: stringValue(h.FQDN())}
	c.current = nil
	if ref.name == "" && ref.ip == "" && ref.fqdn == "" && len(hostMACs(h.Properties)) == 0 {
		return fmt.Errorf("a ReportHost names no host: it has no name, address or MAC")
	}
	if c.results > maxRecords {
		return fmt.Errorf("more than %d results in one scan; split the scan", maxRecords)
	}
	var have *host
	switch {
	case ref.ip != "":
		have = c.byIP[ref.ip]
	case ref.fqdn != "":
		have = c.byFQDN[lower(ref.fqdn)]
	case ref.name != "":
		have = c.byName[lower(ref.name)]
	}
	if have == nil && ref.name != "" {
		if other := c.byName[lower(ref.name)]; other != nil {
			return fmt.Errorf("host %s has two identities in one scan: %s and %s; these are several hosts under one name", ref.name, other.ref.ip, ref.ip)
		}
	}
	if have == nil && ref.fqdn != "" {
		if other := c.byFQDN[lower(ref.fqdn)]; other != nil {
			return fmt.Errorf("host %s has two identities in one scan: %s and %s; these are several hosts under one name", ref.fqdn, other.ref.ip, ref.ip)
		}
	}
	fresh := have == nil
	if fresh {
		have = &host{
			c:          c,
			ref:        ref,
			services:   map[endpoint]map[string]int{},
			detected:   map[endpoint]string{},
			backported: map[endpoint]bool{},
		}
		c.hosts = append(c.hosts, have)
	}
	have.mergeRef(ref)
	if ref.ip != "" {
		c.byIP[ref.ip] = have
	}
	if ref.fqdn != "" {
		c.byFQDN[lower(ref.fqdn)] = have
	}
	if ref.name != "" {
		c.byName[lower(ref.name)] = have
	}
	have.properties(h.Properties)
	if len(have.hostnames()) == 0 && len(have.addresses()) == 0 && len(have.macs) > 0 && !have.warnedNoLink {
		have.warnedNoLink = true
		have.warnf("the host has a MAC but no name or address, so its components and services cannot be linked to it")
	}
	c.current = have
	return nil
}

// Warnings are contradictions the scan data could not resolve. They are
// reported as warning problem records; the output still says what was kept.
func (c *Collector) Warnings() []string { return c.warnings }

func (c *Collector) warnf(format string, args ...any) {
	c.warnings = append(c.warnings, fmt.Sprintf(format, args...))
}

func (h *host) warnf(format string, args ...any) {
	if h.c != nil {
		h.c.warnf(format, args...)
	}
}

func (h *host) label() string {
	if names := h.hostnames(); len(names) > 0 {
		return names[0]
	}
	if addrs := h.addresses(); len(addrs) > 0 {
		return addrs[0]
	}
	if len(h.macs) > 0 {
		return h.macs[0]
	}
	return h.ref.name
}

// AddItem reads one Result into the host AddHost just set.
func (c *Collector) AddItem(it nessus.ReportItem) {
	if c.current == nil {
		return
	}
	c.results++
	if it.PluginOutput != nil {
		c.outputs++
	}
	c.current.results++
	if it.PluginOutput != nil {
		c.current.withOutput++
	}
	c.current.result(&it, c.Packages)
}

func (h *host) mergeRef(ref hostRef) {
	if h.ref.ip == "" {
		h.ref.ip = ref.ip
	}
	for _, name := range []string{ref.fqdn, ref.name} {
		if name != "" && !strings.EqualFold(name, h.ref.fqdn) && !strings.EqualFold(name, h.ref.name) &&
			!slices.ContainsFunc(h.names, func(have string) bool { return strings.EqualFold(have, name) }) {
			h.names = append(h.names, name)
		}
	}
	if h.ref.fqdn == "" {
		h.ref.fqdn = ref.fqdn
	}
	if h.ref.name == "" {
		h.ref.name = ref.name
	}
}

func (h *host) properties(props []nessus.Property) {
	p := map[string]string{}
	for _, prop := range props {
		p[prop.Name] = prop.Value
	}
	started, ended := hostTime(p, "HOST_START"), hostTime(p, "HOST_END")
	if !started.IsZero() && (h.started.IsZero() || started.Before(h.started)) {
		h.started = started
	}
	if ended.After(h.ended) {
		h.ended = ended
	}
	h.credentialed = h.credentialed || strings.EqualFold(p["Credentialed_Scan"], "true")
	for _, mac := range strings.Fields(p["mac-address"]) {
		if hw, err := net.ParseMAC(mac); err == nil && !slices.Contains(h.macs, hw.String()) {
			h.macs = append(h.macs, hw.String())
		}
	}
	// netbios-name can carry the domain, as EXAMPLE\\WEB01.
	netbios := p["netbios-name"]
	for _, name := range []string{p["hostname"], netbios[strings.LastIndexByte(netbios, '\\')+1:]} {
		if name != "" && !slices.ContainsFunc(h.names, func(have string) bool { return strings.EqualFold(have, name) }) {
			h.names = append(h.names, name)
		}
	}
	if device := p["system-type"]; device != "" {
		if h.device == "" {
			h.device = device
		} else if !strings.EqualFold(h.device, device) {
			h.warnf("host %s reports two device types, %q and %q; keeping %q", h.label(), h.device, device, h.device)
		}
	}
	if names := lines(p["operating-system"]); len(names) > 0 {
		if len(h.osNames) == 0 {
			h.osNames = names
			h.osConfidence, _ = strconv.Atoi(p["operating-system-conf"])
		} else if !slices.Equal(h.osNames, names) {
			h.warnf("host %s reports two operating systems, %q and %q; keeping the first", h.label(), strings.Join(h.osNames, "; "), strings.Join(names, "; "))
		}
	}
	for _, key := range sortedKeys(p) {
		if key == "cpe" || strings.HasPrefix(key, "cpe-") {
			h.addCPEs(p[key])
		}
	}
}

// hostTime reads a host's start or end, as a number when the scan has one.
func hostTime(p map[string]string, key string) time.Time {
	if n, err := strconv.ParseInt(p[key+"_TIMESTAMP"], 10, 64); err == nil && n > 0 {
		return time.Unix(n, 0).UTC()
	}
	t, _ := time.Parse(time.ANSIC, p[key])
	return t.UTC()
}

func (h *host) addCPEs(text string) {
	for _, l := range cpeLines(text) {
		n, ok := cpe.Parse(l.name)
		if !ok || !n.Specific() {
			continue
		}
		n.Version = cleanVersion(n.Version)
		same := func(have titledName) bool { return have.name.Key() == n.Key() && have.name.Version == n.Version }
		if i := slices.IndexFunc(h.cpes, same); i < 0 {
			h.cpes = append(h.cpes, titledName{n, l.title})
		} else if h.cpes[i].text == "" {
			h.cpes[i].text = l.title
		}
	}
}

// result reads one result for everything it can say.
func (h *host) result(r *nessus.ReportItem, keepPackages bool) {
	at := endpoint{int(r.Port), strings.ToLower(r.Protocol)}
	if r.Port > 0 && protocolOK(at.protocol) {
		if h.services[at] == nil {
			h.services[at] = map[string]int{}
		}
		h.services[at][r.SvcName]++
		if r.PluginID == pluginServiceDetection {
			if have, ok := h.detected[at]; ok && have != r.SvcName {
				h.warnf("host %s reports two names for %s port %d, %q and %q; keeping %q", h.label(), at.protocol, at.port, have, r.SvcName, have)
			} else if !ok {
				h.detected[at] = r.SvcName
			}
		}
	}
	out := outputOf(r)
	switch r.PluginID {
	case pluginOS:
		if len(h.osNames) == 0 {
			h.readOS(out)
		}
	case pluginScanInfo:
		for _, b := range blocks(out) {
			h.credentialed = h.credentialed || strings.HasPrefix(b["credentialed checks"], "yes")
		}
	case pluginWindowsSoftware:
		h.programs = append(h.programs, windowsPrograms(out)...)
	case pluginPackages:
		manager, list := packages(out)
		h.manager = manager
		if keepPackages {
			h.packages = append(h.packages, list...)
		}
	case pluginHardwareWMI, pluginHardwareDMI, pluginHardwareProduct:
		if hw, ok := readHardware(out); ok {
			h.addHardware(hw)
		}
	case pluginCPE:
		h.addCPEs(out)
		for _, e := range r.Elements {
			if e.Name == "cpe" {
				h.addCPEs(strings.Join(e.Values, "\n"))
			}
		}
	case pluginWindowsVersion:
		for _, line := range lines(out) {
			if key, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(key) == "Operating System Version" {
				h.windowsBuild = cleanVersion(v)
			}
		}
	case pluginDeviceType:
		for _, b := range blocks(out) {
			if h.device == "" {
				h.device = b["remote device type"]
			}
		}
	default:
		switch {
		case slices.Contains(backportPlugins, int(r.PluginID)):
			h.backported[at] = true
		case unsupported(r) || !informational(r):
			h.claim(r)
		default:
			h.detection(r)
		}
	}
}

// readOS reads plugin 11936, for a stream without host records. Several
// systems are one to a line after the first.
func (h *host) readOS(out string) {
	reading := false
	for _, line := range lines(out) {
		key, v, hasKey := strings.Cut(line, " : ")
		switch key = strings.ToLower(strings.TrimSpace(key)); {
		case hasKey && key == "remote operating system":
			reading = true
			h.osNames = append(h.osNames, strings.TrimSpace(v))
		case hasKey && key == "confidence level":
			h.osConfidence, _ = strconv.Atoi(strings.TrimSpace(v))
			return
		case hasKey:
			return
		case reading:
			h.osNames = append(h.osNames, line)
		}
	}
}

func (h *host) addHardware(hw hardware) {
	if h.hardware == nil {
		h.hardware = &hw
		return
	}
	if h.hardware.model != hw.model || !strings.EqualFold(h.hardware.manufacturer, hw.manufacturer) {
		h.warnf("host %s reports two hardware models, %q and %q; keeping %q", h.label(), h.hardware.model, hw.model, h.hardware.model)
	}
}

// lines are the lines that say something, trimmed.
func lines(text string) []string {
	var out []string
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// addresses are the host's IP addresses: the one it was scanned at.
func (h *host) addresses() []string {
	for _, s := range []string{h.ref.ip, h.ref.name} {
		if addr, err := netip.ParseAddr(s); err == nil {
			return []string{addr.String()}
		}
	}
	return nil
}

// hostnames are what the host is called, the fullest name first. A short
// name that only starts the full one is not another name.
func (h *host) hostnames() []string {
	var out []string
	for _, name := range append([]string{h.ref.fqdn, h.ref.name}, h.names...) {
		name = strings.TrimSuffix(strings.TrimSpace(name), ".")
		if _, err := netip.ParseAddr(name); err == nil || name == "" || strings.ContainsAny(name, " \t") {
			continue
		}
		known := func(have string) bool {
			return strings.EqualFold(have, name) || len(have) > len(name) && strings.EqualFold(have[:len(name)+1], name+".")
		}
		if !slices.ContainsFunc(out, known) {
			out = append(out, name)
		}
	}
	return out
}

// Host is one machine as the scan saw it, ready to print.
type Host struct {
	Record *record.Host
	Parts  []record.Record
	Seen   time.Time
}

// Hosts finishes every host and returns them in a stable identity order:
// best name, else first address, else first MAC.
func (c *Collector) Hosts() []*Host {
	out := make([]*Host, 0, len(c.hosts))
	for _, h := range c.hosts {
		out = append(out, h.finish())
	}
	slices.SortStableFunc(out, compareHosts)
	return out
}

// Records finishes every host and returns every record in output order:
// each host, then its operating system, hardware, software and services.
func (c *Collector) Records() []record.Record {
	var out []record.Record
	for _, h := range c.Hosts() {
		out = append(out, *h.Record)
		out = append(out, h.Parts...)
	}
	return out
}

func (h *host) finish() *Host {
	seen := h.ended
	if seen.IsZero() {
		seen = h.started
	}
	names := h.hostnames()
	ips := h.addresses()
	hostname, ip := "", ""
	if len(names) > 0 {
		hostname = names[0]
	}
	if len(ips) > 0 {
		ip = ips[0]
	}
	var aliases []string
	if len(names) > 1 {
		aliases = names[1:]
	}
	rec := &record.Host{
		Kind:       record.KindHost,
		Hostname:   hostname,
		Aliases:    aliases,
		IPs:        ips,
		MACs:       sortedStrings(h.macs),
		Scanner:    scanner,
		ObservedAt: observedAt(seen),
	}
	if device := assetType(h.device, h.osSystem()); device != "" {
		rec.Type = record.HostType(device)
	}
	out := &Host{Record: rec, Seen: seen}
	if os := h.osRecord(hostname, ip, out.Record.ObservedAt); os != nil {
		out.Parts = append(out.Parts, os)
	} else if len(h.osNames) > 0 {
		h.warnf("host %s reports an operating system that cannot be identified (%s); no OS component was emitted", h.label(), strings.Join(h.osNames, "; "))
	}
	if h.hardware != nil {
		out.Parts = append(out.Parts, h.hardware.record(hostname, ip, out.Record.ObservedAt))
	}
	out.Parts = append(out.Parts, h.software(hostname, ip, out.Record.ObservedAt)...)
	out.Parts = append(out.Parts, h.serviceRecords(hostname, ip, out.Record.ObservedAt)...)
	return out
}

// osSystem is the operating system's product and version, for the host type.
func (h *host) osSystem() system {
	if rec := h.osRecord("", "", ""); rec != nil {
		return system{product: rec.Product, version: rec.Version}
	}
	return system{}
}

func (h *host) serviceRecords(hostname, ip, observed string) []record.Record {
	var out []record.Record
	for at, names := range h.services {
		best := h.detected[at]
		if best == "" {
			guess := func(s string) int {
				if s == "" || strings.HasSuffix(s, "?") {
					return 1
				}
				return 0
			}
			for name, n := range names {
				if best == "" || cmp.Or(cmp.Compare(guess(name), guess(best)), cmp.Compare(names[best], n), cmp.Compare(name, best)) < 0 {
					best = name
				}
			}
		}
		out = append(out, record.Service{
			Kind:       record.KindService,
			Hostname:   hostname,
			IP:         ip,
			Port:       at.port,
			Protocol:   record.Protocol(at.protocol),
			Name:       best,
			Scanner:    scanner,
			ObservedAt: observed,
		})
	}
	slices.SortFunc(out, func(a, b record.Record) int {
		x, y := a.(record.Service), b.(record.Service)
		return cmp.Or(cmp.Compare(x.Port, y.Port), cmp.Compare(x.Protocol, y.Protocol), cmp.Compare(x.Name, y.Name))
	})
	return out
}

// compareHosts orders hosts by the identity their services and components
// link to. It never depends on the order the scan lists them in.
func compareHosts(a, b *Host) int {
	return cmp.Or(cmp.Compare(hostKey(a.Record), hostKey(b.Record)), cmp.Compare(a.Record.Hostname, b.Record.Hostname))
}

func hostKey(h *record.Host) string {
	if h.Hostname != "" {
		return "h:" + lower(h.Hostname)
	}
	if len(h.IPs) > 0 {
		return "i:" + h.IPs[0]
	}
	if len(h.MACs) > 0 {
		return "m:" + h.MACs[0]
	}
	return ""
}

func observedAt(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func protocolOK(p string) bool { return p == "tcp" || p == "udp" }

// element is the first value of a ReportItem child element, or "".
func element(r *nessus.ReportItem, name string) string {
	for _, e := range r.Elements {
		if e.Name == name && len(e.Values) > 0 {
			return e.Values[0]
		}
	}
	return ""
}

func elementValues(r *nessus.ReportItem, name string) []string {
	for _, e := range r.Elements {
		if e.Name == name {
			return e.Values
		}
	}
	return nil
}

func outputOf(r *nessus.ReportItem) string {
	if r.PluginOutput == nil {
		return ""
	}
	return *r.PluginOutput
}

// informational reports whether the result is an observation rather than a
// finding. Nessus 4 gave those severity 1, so the risk factor decides too.
func informational(r *nessus.ReportItem) bool {
	return r.Severity == 0 || strings.EqualFold(element(r, "risk_factor"), "None")
}

// unsupported reports whether Nessus says the vendor has given the product
// up. Such a result can have any severity, 0 included.
func unsupported(r *nessus.ReportItem) bool {
	return element(r, "unsupported_by_vendor") == "true"
}

func lower(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

func sortedStrings(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

func stringValue(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func hostMACs(props []nessus.Property) []string {
	var out []string
	for _, p := range props {
		if p.Name == "mac-address" {
			out = append(out, strings.Fields(p.Value)...)
		}
	}
	return out
}
