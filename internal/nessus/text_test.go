package nessus

import "testing"

func TestResolvesPredefinedAndNumericReferences(t *testing.T) {
	cases := []struct {
		name string
		r    rune
		how  resolved
	}{
		{"amp", '&', resolvedChar},
		{"#x1b", '\u001b', resolvedChar},
		{"#233", 'é', resolvedChar},
		{"#xD800", 0, resolvedReplaced},
		{"#x110000", 0, resolvedReplaced},
		{"#junk", 0, resolvedReplaced},
		{"nbsp", 0, resolvedUnknown},
	}
	for _, c := range cases {
		r, how := resolveRef(c.name)
		if r != c.r || how != c.how {
			t.Fatalf("%s: %q %v", c.name, r, how)
		}
	}
}

func TestUnescapesAttributeValues(t *testing.T) {
	var n uint64
	if got, err := unescapeRaw([]byte("A &amp; B &#x41;&#xD800;"), &n); err != nil || got != "A & B A\uFFFD" {
		t.Fatalf("%q %v", got, err)
	}
	if n != 1 {
		t.Fatalf("replaced %d", n)
	}
	if _, err := unescapeRaw([]byte("&nbsp;"), &n); err == nil {
		t.Fatal("unknown entity accepted")
	}
	if _, err := unescapeRaw([]byte("a & b"), &n); err == nil {
		t.Fatal("unescaped & accepted")
	}
}
