package verbs

import (
	"bufio"
	"io"

	"github.com/astr4liteEx/nessie/internal/diag"
	"github.com/astr4liteEx/nessie/internal/input"
	"github.com/astr4liteEx/nessie/internal/jsonobj"
	"github.com/astr4liteEx/nessie/internal/stream"
)

// compared is what diff can name, in this order.
var compared = [...]string{"severity", "plugin_name", "elements", "plugin_output"}

func changed(old, new *stream.Result) []string {
	out := []string{}
	for _, k := range compared {
		a, aok := old.Obj.Get(k)
		b, bok := new.Obj.Get(k)
		if k == "plugin_output" && (!aok || !bok) {
			continue
		}
		if !aok || !bok || !jsonobj.Equal(a, b) {
			out = append(out, k)
		}
	}
	return out
}

func marked(r *stream.Result, state string, changes []string) *jsonobj.Object {
	obj := r.Obj
	d := jsonobj.New()
	d.Set("state", jsonobj.Str(state))
	if changes != nil {
		a := make(jsonobj.Array, len(changes))
		for i, c := range changes {
			a[i] = jsonobj.Str(c)
		}
		d.Set("changed", a)
	}
	obj.Set("diff", d)
	return obj
}

// Diff compares two scans: each Result is marked new, fixed, present or
// host-missing. The old side is held in memory, keyed; the new side streams.
type Diff struct {
	opts      stream.Options
	hosts     *HostSet
	old       []*stream.Result
	oldHost   []int
	byKey     map[Key][]int
	seenHosts map[int]bool
	closed    bool
}

// NewDiff returns the diff verb.
func NewDiff(opts stream.Options) *Diff {
	return &Diff{opts: opts, hosts: NewHostSet(), byKey: map[Key][]int{}, seenHosts: map[int]bool{}}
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
			key := Key{Host: id, PluginID: r.PluginID(), Port: r.Port(), Protocol: r.Str("protocol")}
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
				key := Key{Host: id, PluginID: r.PluginID(), Port: r.Port(), Protocol: r.Str("protocol")}
				if queue := v.byKey[key]; len(queue) > 0 {
					idx := queue[0]
					v.byKey[key] = queue[1:]
					if old := v.old[idx]; old != nil {
						v.old[idx] = nil
						if err := writeValue(w, marked(r, "present", changed(old, r))); err != nil {
							v.closed = true
						}
						return !v.closed
					}
				}
			}
			if err := writeValue(w, marked(r, "new", nil)); err != nil {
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

// Finish writes the old Results the new side didn't have.
func (v *Diff) Finish(w io.Writer) bool {
	for i, r := range v.old {
		if r == nil {
			continue
		}
		state := "fixed"
		if !v.seenHosts[v.oldHost[i]] {
			state = "host-missing"
		}
		if err := writeValue(w, marked(r, state, nil)); err != nil {
			return false
		}
	}
	return true
}

func asObject(v jsonobj.Value) *jsonobj.Object {
	o, _ := jsonobj.AsObject(v)
	return o
}
