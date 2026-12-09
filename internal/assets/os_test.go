package assets

import "testing"

func TestReadSystem(t *testing.T) {
	for in, want := range map[string]system{
		"Microsoft Windows Server 2012 R2 Standard":   {product: "Microsoft Windows Server", version: "2012 R2", edition: "Standard"},
		"Microsoft Windows 11 Enterprise Build 22631": {product: "Microsoft Windows", version: "11", edition: "Enterprise", build: "10.0.22631"},
		"Microsoft Windows Server 2019 Datacenter":    {product: "Microsoft Windows Server", version: "2019", edition: "Datacenter"},
		"Linux Kernel 5.10.0-21-amd64 on Debian 11.6": {product: "Debian", version: "11.6"},
		"Debian GNU/Linux 11.6":                       {product: "Debian", version: "11.6"},
		"Ubuntu Linux 20.04.6 LTS":                    {product: "Ubuntu", version: "20.04.6"},
		"Red Hat Enterprise Linux 8.6 (Ootpa)":        {product: "Red Hat Enterprise Linux", version: "8.6"},
		"VMware ESXi 7.0.3 build-19193900":            {product: "VMware ESXi", version: "7.0.3", build: "19193900"},
		"AIX 7.2":                                     {product: "AIX", version: "7.2"},
		"Some Unheard Of System":                      {product: "Some Unheard Of System"},
	} {
		got := readSystem(in)
		if got != want {
			t.Errorf("readSystem(%q) = %+v, want %+v", in, got, want)
		}
	}
}

func TestAgree(t *testing.T) {
	if s, ok := agree([]string{"Debian 11.6", "Debian GNU/Linux 11.6"}); !ok || s.product != "Debian" || s.version != "11.6" {
		t.Errorf("agree of one system = %+v %v", s, ok)
	}
	if _, ok := agree([]string{"Linux 5.10", "FreeBSD 13.1"}); ok {
		t.Error("two systems were agreed")
	}
	if s, ok := agree([]string{"Microsoft Windows Server 2019 Standard", "Microsoft Windows Server 2019 Datacenter"}); !ok || s.edition != "" {
		t.Errorf("editions were not dropped: %+v %v", s, ok)
	}
}

func TestAssetType(t *testing.T) {
	for _, c := range []struct {
		device string
		system system
		want   string
	}{
		{"switch", system{}, "network-device"},
		{"printer", system{}, "printer"},
		{"general-purpose", system{product: "Microsoft Windows Server"}, "server"},
		{"general-purpose", system{product: "VMware ESXi"}, "server"},
		{"general-purpose", system{product: "Microsoft Windows"}, "workstation"},
		{"general-purpose", system{product: "Debian"}, ""},
	} {
		if got := assetType(c.device, c.system); got != c.want {
			t.Errorf("assetType(%q, %+v) = %q, want %q", c.device, c.system, got, c.want)
		}
	}
}
