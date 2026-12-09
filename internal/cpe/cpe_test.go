package cpe

import "testing"

func TestParse(t *testing.T) {
	for in, want := range map[string]struct {
		key, version, stored, formatted string
		plain                           bool
	}{
		"cpe:/a:apache:tomcat:8.5.62":                                {"a:apache:tomcat", "8.5.62", "cpe:/a:apache:tomcat", "cpe:2.3:a:apache:tomcat:8.5.62:*:*:*:*:*:*:*", true},
		"cpe:2.3:a:apache:tomcat:8.5.62:*:*:*:*:*:*:*":               {"a:apache:tomcat", "8.5.62", "cpe:/a:apache:tomcat", "cpe:2.3:a:apache:tomcat:8.5.62:*:*:*:*:*:*:*", true},
		"CPE:/a:OpenBSD:OpenSSH":                                     {"a:openbsd:openssh", "", "cpe:/a:openbsd:openssh", "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", true},
		"cpe:/o:canonical:ubuntu_linux:20.04:-:lts":                  {"o:canonical:ubuntu_linux", "20.04", "cpe:/o:canonical:ubuntu_linux:::lts", "cpe:2.3:o:canonical:ubuntu_linux:20.04:*:lts:*:*:*:*:*", true},
		"cpe:/a:microsoft:exchange_server:2016:cumulative_update_23": {"a:microsoft:exchange_server", "2016", "cpe:/a:microsoft:exchange_server::cumulative_update_23", "cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_23:*:*:*:*:*:*", true},
		`cpe:2.3:o:cisco:ios:15.2\(4\)e7:*:*:*:*:*:*:*`:              {"o:cisco:ios", "15.2(4)e7", "cpe:/o:cisco:ios", `cpe:2.3:o:cisco:ios:15.2\(4\)e7:*:*:*:*:*:*:*`, true},
		"cpe:/a:joomla:joomla%21:3.9":                                {"a:joomla:joomla!", "3.9", "cpe:/a:joomla:joomla%21", `cpe:2.3:a:joomla:joomla\!:3.9:*:*:*:*:*:*:*`, false},
		"x-cpe:/a:java:java:1.8":                                     {"a:java:java", "1.8", "x-cpe:/a:java:java", "cpe:2.3:a:java:java:1.8:*:*:*:*:*:*:*", false},
	} {
		n, ok := Parse(in)
		if !ok {
			t.Errorf("Parse(%q) refused", in)
			continue
		}
		if n.Key() != want.key || n.Version != want.version || n.String() != want.stored || n.Formatted(n.Version) != want.formatted || n.Plain() != want.plain {
			t.Errorf("Parse(%q) = key %s version %s stored %s formatted %s plain %v", in, n.Key(), n.Version, n.String(), n.Formatted(n.Version), n.Plain())
		}
		// What the inventory keeps reads back as the same product.
		again, ok := Parse(n.String())
		if !ok || again.Key() != n.Key() || len(again.Qualifiers) != len(n.Qualifiers) || again.Version != "" {
			t.Errorf("Parse(%q) reads back as %+v", n.String(), again)
		}
	}
	for _, in := range []string{
		"", "tomcat", "cpe:/", "cpe:/a:apache", "cpe:/a::tomcat", "cpe:/x:apache:tomcat", "cpe:/ao:apache:tomcat", "cpe:/a:*:tomcat",
		"cpe:/a:apache:tom cat", "cpe:/a:apache:%zz", "p-cpe:/a:canonical:ubuntu_linux:openssl", "cpe:2.3:a:apache",
	} {
		if n, ok := Parse(in); ok {
			t.Errorf("Parse(%q) = %+v, want a refusal", in, n)
		}
	}
}

func TestVersionWithUpdate(t *testing.T) {
	for in, want := range map[string]string{
		"cpe:/a:openbsd:openssh:8.4:p1":                              "8.4p1",
		"cpe:/a:microsoft:exchange_server:2016:cumulative_update_23": "2016cumulative_update_23",
		"cpe:/a:apache:tomcat:8.5.62":                                "",
		"cpe:/a:openbsd:openssh":                                     "",
	} {
		n, ok := Parse(in)
		if !ok || n.VersionWithUpdate() != want {
			t.Errorf("Parse(%q) VersionWithUpdate = %q, want %q", in, n.VersionWithUpdate(), want)
		}
	}
}
