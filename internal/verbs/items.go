package verbs

import (
	"bufio"
	"io"
	"strconv"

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

// Items is the items verb: Results grouped by Nessus plugin.
type Items struct {
	opts     stream.Options
	max      int
	groups   []*itemGroup
	index    map[uint64]int
	closed   bool
	finished bool
}

// NewItems returns the items verb with the standard line cap.
func NewItems(opts stream.Options) *Items {
	return &Items{opts: opts, max: stream.MaxLine, index: map[uint64]int{}}
}

// Read reads one input, grouping Results and passing other records through.
func (v *Items) Read(w io.Writer, path string, src *bufio.Reader, format input.Format, d *diag.Diag) bool {
	stream.Read(path, src, format, v.opts, d, func(ev stream.Event) bool {
		switch ev.Kind {
		case stream.ResultEvent:
			r := ev.Result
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
	for _, g := range v.groups {
		for _, rec := range itemRecords(g, v.max, d) {
			if err := writeValue(w, rec); err != nil {
				return false
			}
		}
	}
	return true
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
