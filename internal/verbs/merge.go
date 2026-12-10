package verbs

import (
	"bufio"
	"io"

	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/input"
	"github.com/astr4liteEx/scanparse/internal/jsonobj"
	"github.com/astr4liteEx/scanparse/internal/stream"
)

// Merge de-duplicates Results from several scans: a later scan wins the whole
// record. Each record's scan member is its unit: a key repeated within one
// scan is kept, and a later scan with the key replaces every earlier record
// with it. Inputs, and scans within a stream, are taken in order; list scans
// oldest first.
type Merge struct {
	opts   stream.Options
	raw    bool
	hosts  *HostSet
	kept   map[Key]mergeSlot
	order  []Key
	closed bool
}

type mergeSlot struct {
	scan string
	recs []*stream.Result
}

// NewMerge returns the merge verb. With raw it writes lossless
// nessus-result records; otherwise shared observations.
func NewMerge(opts stream.Options, raw bool) *Merge {
	return &Merge{opts: opts, raw: raw, hosts: NewHostSet(), kept: map[Key]mergeSlot{}}
}

// Read reads one input, keeping the later scan's records.
func (v *Merge) Read(w io.Writer, path string, src *bufio.Reader, format input.Format, d *diag.Diag) bool {
	stream.Read(path, src, format, v.opts, d, func(ev stream.Event) bool {
		switch ev.Kind {
		case stream.ResultEvent:
			r := ev.Result
			key := KeyOf(v.hosts, r)
			scan := string(jsonobj.Append(nil, r.Scan()))
			slot, ok := v.kept[key]
			switch {
			case ok && slot.scan == scan:
				slot.recs = append(slot.recs, r)
				v.kept[key] = slot
			case ok:
				v.kept[key] = mergeSlot{scan: scan, recs: []*stream.Result{r}}
			default:
				v.order = append(v.order, key)
				v.kept[key] = mergeSlot{scan: scan, recs: []*stream.Result{r}}
			}
		case stream.PassEvent:
			if err := writeLine(w, ev.Raw); err != nil {
				v.closed = true
			}
		}
		return !v.closed
	})
	return !v.closed
}

// Write emits the kept Results in first-seen key order. A record that
// cannot be converted is reported and the rest are still written.
func (v *Merge) Write(w io.Writer, d *diag.Diag) bool {
	ok := true
	for _, key := range v.order {
		slot := v.kept[key]
		for _, r := range slot.recs {
			if v.raw {
				obj, err := r.Raw()
				if err != nil {
					d.Error(diag.None(), "dropping a record: "+err.Error())
					ok = false
					continue
				}
				if err := writeValue(w, obj); err != nil {
					return false
				}
				continue
			}
			obs, err := r.Shared()
			if err != nil {
				d.Error(diag.None(), "dropping a record: "+err.Error())
				ok = false
				continue
			}
			if err := ckrecord.Emit(w, obs); err != nil {
				return false
			}
		}
	}
	return ok
}
