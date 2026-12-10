package app

import (
	"io"

	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/nmap"
)

// writeNmapResults emits one shared observation per NSE script. A truncated
// scan leaves the observations of complete hosts, then the problem record.
// nmap scripts have no severity; like an unknown severity elsewhere they
// count as info, so --min-severity above info drops them.
func writeNmapResults(w io.Writer, path string, src io.Reader, output bool, minSeverity *uint8, d *diag.Diag) {
	nmap.Parse(src, path, d, func(h *nmap.Host) bool {
		for _, o := range h.Observations(path, output) {
			if minSeverity != nil && *minSeverity > 0 {
				continue
			}
			if err := ckrecord.Emit(w, o); err != nil {
				d.Error(diag.Path(path), "can't write: "+err.Error())
				return false
			}
		}
		return true
	})
}

// writeNmapAssets collects every complete host, then emits the shared host,
// component and service model in deterministic identity order. Hosts read
// before a later truncation are still emitted.
func writeNmapAssets(w io.Writer, path string, src io.Reader, d *diag.Diag) {
	var hosts []*nmap.Host
	nmap.Parse(src, path, d, func(h *nmap.Host) bool {
		hosts = append(hosts, h)
		return true
	})
	records := nmap.AssetRecords(hosts)
	for _, h := range hosts {
		for _, warning := range h.Warnings {
			d.WarningProblem(diag.Path(path), warning)
		}
	}
	for _, rec := range records {
		if err := ckrecord.Emit(w, rec); err != nil {
			d.Error(diag.Path(path), "can't write: "+err.Error())
			return
		}
	}
}
