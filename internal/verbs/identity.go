package verbs

import (
	"strings"

	"github.com/astr4liteEx/scanparse/internal/jsonobj"
	"github.com/astr4liteEx/scanparse/internal/stream"
)

// fqdn returns a host's fqdn, lowercased with trailing dots removed.
func fqdn(h *jsonobj.Object) (string, bool) {
	v, ok := h.Get("fqdn")
	if !ok {
		return "", false
	}
	s, ok := jsonobj.AsString(v)
	if !ok || s == "" {
		return "", false
	}
	return asciiLower(strings.TrimRight(s, ".")), true
}

// member returns a nonempty string member.
func member(h *jsonobj.Object, k string) (string, bool) {
	v, ok := h.Get(k)
	if !ok {
		return "", false
	}
	s, ok := jsonobj.AsString(v)
	return s, ok && s != ""
}

// sameHost reports whether two host members name the same machine: fqdn if
// both have one, otherwise ip if both have one, otherwise name.
func sameHost(a, b *jsonobj.Object) bool {
	if x, ok := fqdn(a); ok {
		if y, ok := fqdn(b); ok {
			return x == y
		}
	}
	if x, ok := member(a, "ip"); ok {
		if y, ok := member(b, "ip"); ok {
			return x == y
		}
	}
	x, _ := member(a, "name")
	y, _ := member(b, "name")
	return x == y
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// HostSet gives each distinct Host a number, the first match winning, so
// Results can be keyed. A Host is matched once and remembered by its exact
// JSON.
type HostSet struct {
	known []*jsonobj.Object
	cache map[string]int
}

// NewHostSet returns an empty HostSet.
func NewHostSet() *HostSet { return &HostSet{cache: map[string]int{}} }

// ID returns the number of the Host this one matches, adding it if none does.
func (h *HostSet) ID(v jsonobj.Value) int {
	o, _ := jsonobj.AsObject(v)
	if id, ok := h.Find(o); ok {
		return id
	}
	h.known = append(h.known, o)
	id := len(h.known) - 1
	h.cache[string(jsonobj.Append(nil, o))] = id
	return id
}

// Find returns the number of a known Host this one matches, if any.
func (h *HostSet) Find(o *jsonobj.Object) (int, bool) {
	key := string(jsonobj.Append(nil, o))
	if id, ok := h.cache[key]; ok {
		return id, true
	}
	for i, known := range h.known {
		if sameHost(known, o) {
			h.cache[key] = i
			return i, true
		}
	}
	return 0, false
}

// Key is a Result's key: its Host's number, scanner and check_id, port and
// protocol. plugin_id is a Nessus check_id, so raw and shared records made
// from the same Result have the same key.
type Key struct {
	Host     int
	Scanner  string
	CheckID  string
	Port     uint16
	Protocol string
}

// KeyOf returns the key of a Result.
func KeyOf(hosts *HostSet, r *stream.Result) Key {
	return Key{
		Host:     hosts.ID(r.Host()),
		Scanner:  r.Scanner(),
		CheckID:  r.CheckID(),
		Port:     r.Port(),
		Protocol: r.Protocol(),
	}
}
