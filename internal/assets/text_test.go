package assets

import (
	"strings"
	"testing"
)

func TestParsePackages(t *testing.T) {
	manager, list := packages("ii  acl  2.2.53-10  amd64  access control list\nrc  gone  0.9-1  amd64  removed\n")
	if manager != "dpkg" || len(list) != 1 || list[0].name != "acl" || list[0].version != "2.2.53-10" || list[0].architecture != "amd64" {
		t.Errorf("dpkg list = %q %+v", manager, list)
	}
	manager, list = packages("kernel-3.10.0-1160.el7|(none)  Fri 10 Nov 2017\nbash-4.2.46-34.el7|1  Fri 10 Nov 2017\n")
	if manager != "rpm" || len(list) != 2 || list[0].name != "kernel" || list[0].version != "3.10.0-1160.el7" || list[1].version != "1:4.2.46-34.el7" {
		t.Errorf("rpm list = %q %+v", manager, list)
	}
}

func TestHardwareIgnoresIdentifiers(t *testing.T) {
	out := "System Information\n  Serial Number : SECRET-1\n  Manufacturer  : Example Corp.\n  Product Name  : Rack 100\n  UUID          : 0000\n"
	hw, ok := readHardware(out)
	if !ok || hw.manufacturer != "Example Corp." || hw.model != "Rack 100" || hw.virtual {
		t.Errorf("readHardware = %+v %v", hw, ok)
	}
	if hw, ok := readHardware("System Information\n  Manufacturer : Example Corp.\n  Product Name : System Product Name\n"); ok {
		t.Errorf("a placeholder model was read as %+v", hw)
	}
}

func TestBlocks(t *testing.T) {
	out := "Nessus detected 2 installs:\n\n  Path    : C:\\One\n  Version : 1.0\n\n  Path    : D:\\Two\n  Version : 2.0\n"
	got := blocks(out)
	if len(got) != 2 || got[0]["path"] != `C:\One` || got[0]["version"] != "1.0" || got[1]["path"] != `D:\Two` {
		t.Errorf("blocks = %+v", got)
	}
	if v := got[0].first("missing", "version"); v != "1.0" {
		t.Errorf("first = %q", v)
	}
	if v := (block{"model": "Unknown"}).first("model"); v != "" {
		t.Errorf("unknown value = %q, want empty", v)
	}
}

func TestCleanVersion(t *testing.T) {
	for in, want := range map[string]string{
		"2.4.6 (CentOS)":         "2.4.6",
		" 1.2.3 ":                "1.2.3",
		"1.0.":                   "1.0",
		"unknown":                "",
		strings.Repeat("1", 101): "",
	} {
		if got := cleanVersion(in); got != want {
			t.Errorf("cleanVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWindowsProgramsAndBanner(t *testing.T) {
	programsOut := "The following software are installed on the remote host :\n\n" +
		"Example App  [version 2.3.4]  [installed on 2026/01/15]\n" +
		"Plain App\n\n" +
		"The following updates are installed :\n\n" +
		"Example App :\n  KB1  [version 9.9]\n"
	got := windowsPrograms(programsOut)
	if len(got) != 2 || got[0].name != "Example App" || got[0].version != "2.3.4" || got[1].name != "Plain App" || got[1].version != "" {
		t.Errorf("windowsPrograms = %+v", got)
	}
	if m := banner.FindStringSubmatch("Server: Apache/2.4.54 (Debian)"); m == nil || m[1] != "2.4.54" {
		t.Errorf("banner match = %v", m)
	}
}
