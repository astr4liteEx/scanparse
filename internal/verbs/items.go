package verbs

import (
	"bufio"
	"bytes"
	"io"
	"strconv"

	ckrecord "github.com/astr4liteEx/chainkit/record"

	"github.com/astr4liteEx/nessie/internal/diag"
	"github.com/astr4liteEx/nessie/internal/input"
	"github.com/astr4liteEx/nessie/internal/jsonobj"
	"github.com/astr4liteEx/nessie/internal/stream"
)

// itemGroup is one Item being built.
type itemGroup struct {
	pluginID     uint64
	pluginName   string
	pluginFamily string
	severity     uint8
	scans        []jsonobj.Value
	elements     []itemElement
	hosts        []itemHost
	hostIndex    map[string]int
}

type itemElement struct {
	name   string
	values []string
	seen   map[string]bool
}

type itemHost struct {
	host      jsonobj.Value
	endpoints []jsonobj.Value
}

func newItemGroup(r *stream.Result) *itemGroup {
	return &itemGroup{
		pluginID:     r.PluginID(),
		pluginName:   r.Str("plugin_name"),
		pluginFamily: r.Str("plugin_family"),
		hostIndex:    map[string]int{},
	}
}

func (g *itemGroup) add(r *stream.Result) {
	if s := r.Severity(); s > g.severity {
		g.severity = s
	}
	scan := r.Scan()
	if !containsValue(g.scans, scan) {
		g.scans = append(g.scans, scan)
	}
	for _, m := range r.Elements().Members {
		i := -1
		for j := range g.elements {
			if g.elements[j].name == m.Key {
				i = j
				break
			}
		}
		if i < 0 {
			g.elements = append(g.elements, itemElement{name: m.Key, seen: map[string]bool{}})
			i = len(g.elements) - 1
		}
		values, _ := jsonobj.AsArray(m.Value)
		for _, v := range values {
			s, ok := jsonobj.AsString(v)
			if !ok || g.elements[i].seen[s] {
				continue
			}
			g.elements[i].seen[s] = true
			g.elements[i].values = append(g.elements[i].values, s)
		}
	}
	ep := jsonobj.New()
	ep.Set("port", jsonobj.Uint(uint64(r.Port())))
	ep.Set("protocol", jsonobj.Str(r.Str("protocol")))
	ep.Set("svc_name", jsonobj.Str(r.Str("svc_name")))
	ep.Set("severity", jsonobj.Uint(uint64(r.Severity())))
	if out, ok := r.Output(); ok {
		ep.Set("plugin_output", jsonobj.Str(out))
	}
	host := r.Host()
	key := string(jsonobj.Append(nil, host))
	i, ok := g.hostIndex[key]
	if !ok {
		i = len(g.hosts)
		g.hostIndex[key] = i
		g.hosts = append(g.hosts, itemHost{host: host})
	}
	g.hosts[i].endpoints = append(g.hosts[i].endpoints, ep)
}

func containsValue(values []jsonobj.Value, v jsonobj.Value) bool {
	for _, x := range values {
		if jsonobj.Equal(x, v) {
			return true
		}
	}
	return false
}

// head returns the record without its hosts.
func (g *itemGroup) head() *jsonobj.Object {
	m := jsonobj.New()
	m.Set("kind", jsonobj.Str("nessus-item"))
	m.Set("schema_version", jsonobj.Uint(1))
	m.Set("scan", jsonobj.Array(g.scans))
	m.Set("plugin_id", jsonobj.Uint(g.pluginID))
	m.Set("plugin_name", jsonobj.Str(g.pluginName))
	m.Set("plugin_family", jsonobj.Str(g.pluginFamily))
	m.Set("severity", jsonobj.Uint(uint64(g.severity)))
	elements := jsonobj.New()
	for _, e := range g.elements {
		a := make(jsonobj.Array, len(e.values))
		for i, v := range e.values {
			a[i] = jsonobj.Str(v)
		}
		elements.Set(e.name, a)
	}
	m.Set("elements", elements)
	return m
}

func hostEntry(host jsonobj.Value, endpoints []jsonobj.Value) *jsonobj.Object {
	o := jsonobj.New()
	o.Set("host", host)
	o.Set("endpoints", jsonobj.Array(endpoints))
	return o
}

// itemRecords returns the records for one Item: one, or several parts when a
// single line would pass max bytes. A Host whose entry alone passes it loses
// its plugin_output, with an error.
func itemRecords(g *itemGroup, max int, d *diag.Diag) []*jsonobj.Object {
	head := g.head()
	headSize := jsonobj.Size(head)
	entries := make([]*jsonobj.Object, 0, len(g.hosts))
	for _, h := range g.hosts {
		eps := h.endpoints
		entry := hostEntry(h.host, eps)
		if jsonobj.Size(entry)+headSize+64 > max {
			for _, ep := range eps {
				ep.(*jsonobj.Object).Delete("plugin_output")
			}
			entry = hostEntry(h.host, eps)
			d.Error(diag.None(), "Nessus plugin "+strconv.FormatUint(g.pluginID, 10)+
				": the output on Host "+string(jsonobj.Append(nil, h.host))+" alone passes "+
				strconv.Itoa(max/(1024*1024))+" MiB, so it was left out")
		}
		entries = append(entries, entry)
	}
	whole := func(hosts []jsonobj.Value) *jsonobj.Object {
		m := jsonobj.New()
		m.Members = append(m.Members, head.Members...)
		m.Set("hosts", jsonobj.Array(hosts))
		return m
	}
	values := make([]jsonobj.Value, len(entries))
	for i, e := range entries {
		values[i] = e
	}
	one := whole(values)
	if jsonobj.Size(one) <= max {
		return []*jsonobj.Object{one}
	}
	// Pack whole Hosts into parts, in order.
	base := jsonobj.Size(whole(nil)) + 64
	parts := [][]jsonobj.Value{{}}
	used := base
	for _, e := range entries {
		n := jsonobj.Size(e) + 1
		if used+n > max && len(parts[len(parts)-1]) > 0 {
			parts = append(parts, nil)
			used = base
		}
		used += n
		parts[len(parts)-1] = append(parts[len(parts)-1], e)
	}
	count := len(parts)
	out := make([]*jsonobj.Object, 0, count)
	for i, hosts := range parts {
		m := whole(hosts)
		part := jsonobj.New()
		part.Set("index", jsonobj.Uint(uint64(i+1)))
		part.Set("count", jsonobj.Uint(uint64(count)))
		m.Set("part", part)
		out = append(out, m)
	}
	return out
}

// sharedGroup is one (scanner, check_id) group of shared observations.
type sharedGroup struct {
	scanner string
	checkID string
	recs    []*stream.Result
}

// Items is the items verb: Results grouped by scanner and check_id.
type Items struct {
	opts     stream.Options
	raw      bool
	max      int
	groups   []*itemGroup
	index    map[uint64]int
	shared   []*sharedGroup
	sharedAt map[[2]string]int
	closed   bool
	finished bool
}

// NewItems returns the items verb with the standard line cap. With raw it
// groups lossless Results into nessus-item records; otherwise it emits shared
// observations in check order.
func NewItems(opts stream.Options, raw bool) *Items {
	return &Items{opts: opts, raw: raw, max: stream.MaxLine, index: map[uint64]int{}, sharedAt: map[[2]string]int{}}
}

// Read reads one input, grouping Results and passing other records through.
func (v *Items) Read(w io.Writer, path string, src *bufio.Reader, format input.Format, d *diag.Diag) bool {
	stream.Read(path, src, format, v.opts, d, func(ev stream.Event) bool {
		switch ev.Kind {
		case stream.ResultEvent:
			r := ev.Result
			if !v.raw {
				key := [2]string{r.Scanner(), r.CheckID()}
				i, ok := v.sharedAt[key]
				if !ok {
					i = len(v.shared)
					v.sharedAt[key] = i
					v.shared = append(v.shared, &sharedGroup{scanner: key[0], checkID: key[1]})
				}
				v.shared[i].recs = append(v.shared[i].recs, r)
				return !v.closed
			}
			obj, err := r.Raw()
			if err != nil {
				d.Error(diag.Path(path), "dropping a record: "+err.Error())
				return !v.closed
			}
			if r.Kind != stream.KindResult {
				r = &stream.Result{Kind: stream.KindResult, Obj: obj, Path: r.Path}
			}
			i, ok := v.index[r.PluginID()]
			if !ok {
				i = len(v.groups)
				v.index[r.PluginID()] = i
				v.groups = append(v.groups, newItemGroup(r))
			}
			v.groups[i].add(r)
		case stream.PassEvent:
			if err := writeLine(w, ev.Raw); err != nil {
				v.closed = true
			}
		}
		return !v.closed
	})
	return !v.closed
}

// Write emits every Item, after all inputs have been read.
func (v *Items) Write(w io.Writer, d *diag.Diag) bool {
	v.finished = true
	if !v.raw {
		for _, g := range v.shared {
			for _, r := range g.recs {
				obs, err := r.Shared()
				if err != nil {
					return false
				}
				if !v.writeObservation(w, obs, d) {
					return false
				}
			}
		}
		return true
	}
	for _, g := range v.groups {
		for _, rec := range itemRecords(g, v.max, d) {
			if err := writeValue(w, rec); err != nil {
				return false
			}
		}
	}
	return true
}

// writeObservation writes one observation, dropping evidence when the line
// would pass the cap, as the lossless item writer does.
func (v *Items) writeObservation(w io.Writer, obs *ckrecord.Observation, d *diag.Diag) bool {
	var buf bytes.Buffer
	if err := ckrecord.Emit(&buf, obs); err != nil {
		return false
	}
	if buf.Len() > v.max && obs.Evidence != "" {
		obs.Evidence = ""
		buf.Reset()
		if err := ckrecord.Emit(&buf, obs); err != nil {
			return false
		}
		d.Error(diag.None(), "Nessus plugin "+obs.CheckID+
			": the evidence alone passes "+strconv.Itoa(v.max/(1024*1024))+" MiB, so it was left out")
	}
	_, err := w.Write(buf.Bytes())
	return err == nil
}

func writeLine(w io.Writer, raw []byte) error {
	if _, err := w.Write(raw); err != nil {
		return err
	}
	_, err := w.Write([]byte{'\n'})
	return err
}

func writeValue(w io.Writer, v jsonobj.Value) error {
	line := jsonobj.Append(nil, v)
	line = append(line, '\n')
	_, err := w.Write(line)
	return err
}
