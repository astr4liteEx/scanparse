package vers

import "testing"

func TestCompare(t *testing.T) {
	const unknown = 9
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"8.5.62", "8.5.100", -1},
		{"8.5.100", "8.5.62", 1},
		{"8.5.62", "8.5.62", 0},
		{"2.4.58.0", "2.4.58", 0},
		{"2.4.58.0", "2.4.71", -1},
		{"v1.2", "1.2.0", 0},
		{"10.00.1835", "10.0.1835", 0},
		{"1.99999999999999999999999", "1.100000000000000000000000", -1},
		{"9.4.", "9.4.1", unknown},
		// A release's name is not a point release of it.
		{"11", "11.11", unknown},
		{"20.04", "20.04.6", unknown},
		{"10.0.17763.1", "10.0.17763", unknown},
		{"7.0.3", "7.0 Update 3w", unknown},
		{"15.0.2000.5", "15.0.4510.2 CU32+GDR", -1},
		// Letter releases, patches, updates and hot fixes.
		{"1.1.1k", "1.1.1w", -1},
		{"1.1.1", "1.1.1a", -1},
		{"1.8.0_202", "1.8.0_431", -1},
		{"8u431", "8u202", 1},
		{"11.1.16-h4", "11.1.16-h6", -1},
		{"9.2p1", "9.2p1", 0},
		{"9.2", "9.2p1", -1},
		// Pre-releases come before the release.
		{"2.0-rc1", "2.0", -1},
		{"2.0-rc2", "2.0-rc1", 1},
		{"3.12.0b2", "3.12.0", -1},
		{"5.0.0.Final", "5.0.0", 0},
		// No known order.
		{"5.0.51a-3ubuntu5", "5.0.51a", unknown},
		{"5.0.51a-3ubuntu5", "5.0.96", -1},
		{"1.0-foo1", "1.0-bar1", unknown},
		{"unknown", "1.0", unknown},
		{"", "1.0", unknown},
		{"2019", "10.0.17763", 1},
	} {
		got, ok := Compare(c.a, c.b)
		if !ok {
			got = unknown
		}
		if got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if back, ok := Compare(c.b, c.a); ok != (c.want != unknown) || ok && back != -c.want {
			t.Errorf("Compare(%q, %q) = %d %v, not the reverse", c.b, c.a, back, ok)
		}
	}
}

func TestEqual(t *testing.T) {
	if !Equal("2.4.58.0", "2.4.58") || !Equal("r2", "R2") || Equal("", "") || Equal("11", "11.11") {
		t.Error("Equal is wrong")
	}
}

func TestUpstream(t *testing.T) {
	for in, want := range map[string]string{
		"5.0.51a-3ubuntu5":          "5.0.51a",
		"1:9.2p1-2+deb12u1":         "9.2p1",
		"7.4p1-23.el7_9":            "7.4p1",
		"10.3.39-MariaDB-0+deb10u2": "10.3.39",
		"8.5.62":                    "",
		"1.1.1k-fips":               "",
		"2.0-rc1":                   "",
	} {
		if got, ok := Upstream(in); got != want || ok != (want != "") {
			t.Errorf("Upstream(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
}
