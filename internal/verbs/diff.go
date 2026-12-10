package verbs

import (
	"bufio"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"slices"

	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/scanparse/internal/diag"
	"github.com/astr4liteEx/scanparse/internal/input"
	"github.com/astr4liteEx/scanparse/internal/jsonobj"
	"github.com/astr4liteEx/scanparse/internal/stream"
)

// comparedRaw is what a lossless diff can name, in this order.
var comparedRaw = [...]string{"severity", "plugin_name", "elements", "plugin_output"}

// comparedShared is what a shared diff can name.
var comparedShared = [...]string{"severity", "title", "cve", "cwe", "cvss", "evidence"}

func changedRaw(old, new *jsonobj.Object) []string {
	out := []string{}
	for _, k := range comparedRaw {
		a, aok := old.Get(k)
		b, bok := new.Get(k)
		if k == "plugin_output" && (!aok || !bok) {
			continue
		}
		if !aok || !bok || !jsonobj.Equal(a, b) {
			out = append(out, k)
		}
	}
	return out
}

func changedShared(old, new *ckrecord.Observation) []string {
	out := []string{}
	if old.Severity != new.Severity {
		out = append(out, "severity")
	}
	if old.Title != new.Title {
		out = append(out, "title")
	}
	if !slices.Equal(old.CVE, new.CVE) {
		out = append(out, "cve")
	}
	if !slices.Equal(old.CWE, new.CWE) {
		out = append(out, "cwe")
	}
	if !sameCVSS(old.CVSS, new.CVSS) {
		out = append(out, "cvss")
	}
	if old.Evidence != "" && new.Evidence != "" && old.Evidence != new.Evidence {
		out = append(out, "evidence")
	}
	return out
}

func sameCVSS(a, b *ckrecord.CVSS) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if a.Vector != b.Vector {
		return false
	}
	if a.Score == nil || b.Score == nil {
		return a.Score == nil && b.Score == nil
	}
	return *a.Score == *b.Score
}

func markedRaw(r *jsonobj.Object, state string, changes []string) *jsonobj.Object {
	d := jsonobj.New()
	d.Set("state", jsonobj.Str(state))
	if changes != nil {
		a := make(jsonobj.Array, len(changes))
		for i, c := range changes {
			a[i] = jsonobj.Str(c)
		}
		d.Set("changed", a)
	}
	r.Set("diff", d)
	return r
}

type diffMark struct {
	State   string    `json:"state"`
	Changed *[]string `json:"changed,omitempty"`
}

func markedShared(o *ckrecord.Observation, state string, changes []string) *ckrecord.Observation {
	d := diffMark{State: state}
	if changes != nil {
		d.Changed = &changes
	}
	b, err := json.Marshal(d)
	if err == nil {
		if o.Extra == nil {
			o.Extra = map[string]jsontext.Value{}
		}
		o.Extra["diff"] = jsontext.Value(b)
	}
	return o
}

// Diff compares two scans: each Result is marked new, fixed, present or
// host-missing. The old side is held in memory, keyed; the new side streams.
type Diff struct {
	opts      stream.Options
	raw       bool
	hosts     *HostSet
	old       []*stream.Result
	oldHost   []int
	byKey     map[Key][]int
	seenHosts map[int]bool
	closed    bool
}

// NewDiff returns the diff verb. With raw it writes lossless nessus-result
// records; otherwise shared observations.
func NewDiff(opts stream.Options, raw bool) *Diff {
	return &Diff{opts: opts, raw: raw, hosts: NewHostSet(), byKey: map[Key][]int{}, seenHosts: map[int]bool{}}
}

// ReadOld reads and keys the old side, passing other records through.
func (v *Diff) ReadOld(w io.Writer, path string, src *bufio.Reader, format input.Format, d *diag.Diag) bool {
	ok := stream.Read(path, src, format, v.opts, d, func(ev stream.Event) bool {
		switch ev.Kind {
		case stream.HostEvent:
			v.hosts.ID(ev.Host)
		case stream.ResultEvent:
			r := ev.Result
			id := v.hosts.ID(r.Host())
			key := KeyOf(v.hosts, r)
			v.byKey[key] = append(v.byKey[key], len(v.old))
			v.oldHost = append(v.oldHost, id)
			v.old = append(v.old, r)
		case stream.PassEvent:
			if err := writeLine(w, ev.Raw); err != nil {
				v.closed = true
			}
		}
		return !v.closed
	})
	return ok && !v.closed
}

// ReadNew streams the new side against the old, writing new and present
// Results as they arrive.
func (v *Diff) ReadNew(w io.Writer, path string, src *bufio.Reader, format input.Format, d *diag.Diag) bool {
	ok := stream.Read(path, src, format, v.opts, d, func(ev stream.Event) bool {
		switch ev.Kind {
		case stream.HostEvent:
			if id, ok := v.hosts.Find(ev.Host); ok {
				v.seenHosts[id] = true
			}
		case stream.ResultEvent:
			r := ev.Result
			id, known := v.hosts.Find(asObject(r.Host()))
			if known {
				v.seenHosts[id] = true
				key := KeyOf(v.hosts, r)
				if queue := v.byKey[key]; len(queue) > 0 {
					idx := queue[0]
					v.byKey[key] = queue[1:]
					if old := v.old[idx]; old != nil {
						v.old[idx] = nil
						if !v.writeMarked(w, r, old, "present", true, d) {
							v.closed = true
						}
						return !v.closed
					}
				}
			}
			if !v.writeMarked(w, r, nil, "new", false, d) {
				v.closed = true
			}
		case stream.PassEvent:
			if err := writeLine(w, ev.Raw); err != nil {
				v.closed = true
			}
		}
		return !v.closed
	})
	return ok && !v.closed
}

// writeMarked writes r marked state. When compare is true, old is the
// matching old-side record and its changed members are reported.
func (v *Diff) writeMarked(w io.Writer, r, old *stream.Result, state string, compare bool, d *diag.Diag) bool {
	if v.raw {
		obj, err := r.Raw()
		if err != nil {
			d.Error(diag.None(), "dropping a record: "+err.Error())
			return false
		}
		var changes []string
		if compare {
			oldObj, err := old.Raw()
			if err != nil {
				d.Error(diag.None(), "dropping a record: "+err.Error())
				return false
			}
			changes = changedRaw(oldObj, obj)
		}
		return writeValue(w, markedRaw(obj, state, changes)) == nil
	}
	obs, err := r.Shared()
	if err != nil {
		d.Error(diag.None(), "dropping a record: "+err.Error())
		return false
	}
	var changes []string
	if compare {
		oldObs, err := old.Shared()
		if err != nil {
			d.Error(diag.None(), "dropping a record: "+err.Error())
			return false
		}
		changes = changedShared(oldObs, obs)
	}
	return ckrecord.Emit(w, markedShared(obs, state, changes)) == nil
}

// Finish writes the old Results the new side didn't have.
func (v *Diff) Finish(w io.Writer, d *diag.Diag) bool {
	for i, r := range v.old {
		if r == nil {
			continue
		}
		state := "fixed"
		if !v.seenHosts[v.oldHost[i]] {
			state = "host-missing"
		}
		if !v.writeMarked(w, r, nil, state, false, d) {
			return false
		}
	}
	return true
}

func asObject(v jsonobj.Value) *jsonobj.Object {
	o, _ := jsonobj.AsObject(v)
	return o
}
