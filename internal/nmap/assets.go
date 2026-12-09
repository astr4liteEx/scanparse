package nmap

import (
	"cmp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/astr4liteEx/chainkit/record"
)

// AssetRecords returns every shared host, component and service record for
// the parsed hosts. Hosts are ordered by the identity their parts link to,
// and each host is followed by its OS and services; the order never depends
// on the order nmap listed the hosts in.
func AssetRecords(hosts []*Host) []record.Record {
	out := make([]*Host, 0, len(hosts))
	for _, h := range hosts {
		if h != nil {
			out = append(out, h)
		}
	}
	slices.SortStableFunc(out, compareHosts)
	var records []record.Record
	for _, h := range out {
		records = append(records, h.Record())
		records = append(records, h.parts()...)
	}
	return records
}

// Record builds the shared host record.
func (h *Host) Record() record.Host {
	rec := record.Host{
		Kind:       record.KindHost,
		Hostname:   h.HostnameValue(),
		Aliases:    h.Aliases(),
		IPs:        h.ipAddrs(),
		MACs:       h.macs(),
		Scanner:    Scanner,
		ObservedAt: h.ObservedAt(),
	}
	if t := h.hostType(); t != "" {
		rec.Type = record.HostType(t)
	}
	return rec
}

// parts builds the host's OS and service records. Only an OS nmap actually
// matched is emitted; nmap reports no hardware model, so no hardware
// component is invented from a MAC vendor.
func (h *Host) parts() []record.Record {
	if !h.linkable() {
		if len(h.services()) > 0 || h.osMatch() != nil {
			h.warn("host " + h.label() + " has no name or address; its components and services cannot be linked to it")
		}
		return nil
	}
	var out []record.Record
	if rec := h.osRecord(); rec != nil {
		out = append(out, *rec)
	}
	for _, rec := range h.serviceRecords() {
		out = append(out, rec)
	}
	return out
}

func (h *Host) label() string {
	if name := h.HostnameValue(); name != "" {
		return name
	}
	if ip := h.PrimaryIP(); ip != "" {
		return ip
	}
	if macs := h.macs(); len(macs) > 0 {
		return macs[0]
	}
	return ""
}

// osRecord builds one OS component from the best fingerprint. Candidates
// keeps the other fingerprints, sorted, so an inventory can see the
// disagreement.
func (h *Host) osRecord() *record.Component {
	m := h.osMatch()
	if m == nil {
		return nil
	}
	class := m.osClass()
	product := ""
	if class != nil {
		product = strings.TrimSpace(class.OSFamily)
	}
	if product == "" {
		product = strings.TrimSpace(m.Name)
	}
	if product == "" {
		return nil
	}
	rec := record.Component{
		Kind:       record.KindComponent,
		Type:       record.ComponentOS,
		Hostname:   h.HostnameValue(),
		IP:         h.PrimaryIP(),
		Product:    product,
		Detected:   "osmatch",
		Scanner:    Scanner,
		ObservedAt: h.ObservedAt(),
	}
	if class != nil {
		rec.Version = strings.TrimSpace(class.OSGen)
		if len(class.CPEs) > 0 {
			rec.CPE = class.CPEs[0]
		}
	}
	if m.Accuracy > 0 && m.Accuracy <= 100 {
		accuracy := m.Accuracy
		rec.Confidence = &accuracy
	}
	rec.Candidates = h.osCandidates(m)
	return &rec
}

// osCandidates lists the other fingerprints' names, deduplicated and sorted.
func (h *Host) osCandidates(best *OSMatch) []string {
	var out []string
	seen := map[string]bool{strings.ToLower(strings.TrimSpace(best.Name)): true}
	for i := range h.OSMatches {
		name := strings.TrimSpace(h.OSMatches[i].Name)
		key := strings.ToLower(name)
		if name == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, name)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

// service is one open tcp/udp service while duplicates are merged.
type service struct {
	port     uint16
	protocol string
	name     string
	product  string
	version  string
}

// services merges duplicate port/protocol entries, keeping the first
// nonempty value and recording a warning when two descriptions disagree.
func (h *Host) services() []service {
	var out []service
	index := map[[2]string]int{}
	for _, p := range h.Ports {
		if p.State != "open" || p.Port < 1 {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(p.Protocol))
		if proto != "tcp" && proto != "udp" {
			continue
		}
		key := [2]string{proto, strconv.FormatUint(uint64(p.Port), 10)}
		i, ok := index[key]
		if !ok {
			s := service{port: p.Port, protocol: proto}
			if p.Service != nil {
				s.name = strings.TrimSpace(p.Service.Name)
				s.product = strings.TrimSpace(p.Service.Product)
				s.version = strings.TrimSpace(p.Service.Version)
			}
			index[key] = len(out)
			out = append(out, s)
			continue
		}
		s := &out[i]
		if p.Service == nil {
			continue
		}
		take := func(dst *string, value string) {
			value = strings.TrimSpace(value)
			if *dst == "" {
				*dst = value
				return
			}
			if value != "" && value != *dst {
				h.warn("host " + h.label() + ": port " + strconv.FormatUint(uint64(p.Port), 10) + "/" + proto +
					" is reported twice; keeping the first service description")
			}
		}
		take(&s.name, p.Service.Name)
		take(&s.product, p.Service.Product)
		take(&s.version, p.Service.Version)
	}
	return out
}

func (h *Host) serviceRecords() []record.Record {
	services := h.services()
	sort.Slice(services, func(i, j int) bool {
		a, b := services[i], services[j]
		return cmp.Or(cmp.Compare(a.port, b.port), cmp.Compare(a.protocol, b.protocol), cmp.Compare(a.name, b.name)) < 0
	})
	out := make([]record.Record, 0, len(services))
	for _, s := range services {
		out = append(out, record.Service{
			Kind:       record.KindService,
			Hostname:   h.HostnameValue(),
			IP:         h.PrimaryIP(),
			Port:       int(s.port),
			Protocol:   record.Protocol(s.protocol),
			Name:       s.name,
			Product:    s.product,
			Version:    s.version,
			Scanner:    Scanner,
			ObservedAt: h.ObservedAt(),
		})
	}
	return out
}

func compareHosts(a, b *Host) int {
	return cmp.Or(cmp.Compare(hostKey(a), hostKey(b)), cmp.Compare(a.BestName(), b.BestName()))
}

// hostKey is the identity a component or service links to, folded so XML
// order and name case do not change the output order.
func hostKey(h *Host) string {
	if name := h.HostnameValue(); name != "" {
		return "h:" + strings.ToLower(strings.TrimSuffix(name, "."))
	}
	if ips := h.ipAddrs(); len(ips) > 0 {
		return "i:" + ips[0]
	}
	if macs := h.macs(); len(macs) > 0 {
		return "m:" + strings.ToLower(macs[0])
	}
	return ""
}
