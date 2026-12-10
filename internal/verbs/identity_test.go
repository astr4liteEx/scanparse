package verbs

import (
	"testing"

	"github.com/astr4liteEx/scanparse/internal/jsonobj"
)

func host(t *testing.T, body string) *jsonobj.Object {
	t.Helper()
	o, err := jsonobj.ParseObject([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestSameHostMatchesOnFqdnThenIPThenName(t *testing.T) {
	a := host(t, `{"name":"x","ip":"192.0.2.1","fqdn":"Web.Example.test."}`)
	if !sameHost(a, host(t, `{"name":"y","ip":"192.0.2.9","fqdn":"web.example.test"}`)) {
		t.Error("same fqdn did not match")
	}
	if sameHost(a, host(t, `{"name":"x","ip":"192.0.2.1","fqdn":"other.example.test"}`)) {
		t.Error("different fqdns matched")
	}
	if !sameHost(a, host(t, `{"name":"z","ip":"192.0.2.1"}`)) {
		t.Error("same ip did not match")
	}
	if sameHost(a, host(t, `{"name":"x","ip":"192.0.2.2"}`)) {
		t.Error("different ips matched")
	}
	if !sameHost(host(t, `{"name":"agent-1"}`), host(t, `{"name":"agent-1","ip":"192.0.2.3"}`)) {
		t.Error("same name did not match")
	}
}

func TestHostsNumberByFirstMatch(t *testing.T) {
	h := NewHostSet()
	a := h.ID(host(t, `{"name":"a","ip":"192.0.2.1"}`))
	b := h.ID(host(t, `{"name":"b","ip":"192.0.2.2"}`))
	if a == b {
		t.Fatal("different Hosts got one number")
	}
	if got := h.ID(host(t, `{"name":"renamed","ip":"192.0.2.1"}`)); got != a {
		t.Errorf("matching Host number = %d, want %d", got, a)
	}
	if _, ok := h.Find(host(t, `{"name":"c","ip":"192.0.2.3"}`)); ok {
		t.Error("unknown Host matched")
	}
}
