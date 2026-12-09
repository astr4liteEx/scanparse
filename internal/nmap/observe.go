package nmap

import (
	"encoding/json"
	"encoding/json/jsontext"

	"github.com/astr4liteEx/chainkit/record"
)

// Observations maps a host's NSE scripts to shared observations. Host-level
// scripts have no port; a script inside a port keeps that port and protocol.
// Evidence is the script's output, and is kept only when output is true,
// as for Nessus Results.
func (h *Host) Observations(path string, output bool) []*record.Observation {
	var out []*record.Observation
	for _, s := range h.Scripts {
		if o := h.observation(s, path, output, 0, ""); o != nil {
			out = append(out, o)
		}
	}
	for _, p := range h.Ports {
		for _, s := range p.Scripts {
			if o := h.observation(s, path, output, p.Port, p.Protocol); o != nil {
				out = append(out, o)
			}
		}
	}
	return out
}

func (h *Host) observation(s Script, path string, output bool, port uint16, protocol string) *record.Observation {
	id := s.ID
	o := &record.Observation{
		Kind:          record.KindObservation,
		SchemaVersion: 1,
		Scanner:       Scanner,
		CheckID:       id,
		Title:         id,
		Target: record.ObservationTarget{
			Host: h.BestName(),
			IP:   h.PrimaryIP(),
		},
		ObservedAt: h.ObservedAt(),
		Extra:      map[string]jsontext.Value{"scan": scanValue(path)},
	}
	if port >= 1 && port <= 65535 {
		o.Target.Port = int(port)
	}
	switch protocol {
	case "tcp", "udp":
		o.Target.Protocol = record.Protocol(protocol)
	}
	if output && s.Output != "" {
		o.Evidence = s.Output
	}
	return o
}

// scanValue is the observation's scan member, naming the input file so merge
// keeps that scan's records together even when another scanner follows.
func scanValue(path string) jsontext.Value {
	file, err := json.Marshal(path)
	if err != nil {
		file = []byte(`""`)
	}
	out := make([]byte, 0, len(file)+10)
	out = append(out, `{"file":`...)
	out = append(out, file...)
	out = append(out, '}')
	return jsontext.Value(out)
}
