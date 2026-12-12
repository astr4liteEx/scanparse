package pack

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallDefaultsUnknownAndDisabled(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "scanners")
	rec, err := Install(dir, "../../testdata/scanners/acme/pack.yaml", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Trust != TrustUnknown || rec.Enabled {
		t.Fatalf("record = %+v", rec)
	}
	enabled, err := Enabled(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(enabled) != 0 {
		t.Fatalf("enabled = %d", len(enabled))
	}
	packs, problems, err := Installed(dir)
	if err != nil || len(problems) != 0 || len(packs) != 1 {
		t.Fatalf("installed = %d problems %v err %v", len(packs), problems, err)
	}
}

func TestInstallEnableRequiresTrust(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "scanners")
	if _, err := Install(dir, "../../testdata/scanners/acme/pack.yaml", "", true); err == nil || !strings.Contains(err.Error(), "--enable requires") {
		t.Fatalf("err = %v", err)
	}
	if _, err := Install(dir, "../../testdata/scanners/acme/pack.yaml", "built-in", false); err == nil {
		t.Fatal("built-in trust was accepted")
	}
}

func TestInstallEnableAndTamper(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "scanners")
	if _, err := Install(dir, "../../testdata/scanners/acme/pack.yaml", TrustLocal, true); err != nil {
		t.Fatal(err)
	}
	enabled, err := Enabled(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(enabled) != 1 || enabled[0].ID != "acme" || !enabled[0].Enabled {
		t.Fatalf("enabled = %+v", enabled)
	}
	installed := filepath.Join(dir, "acme", "pack.yaml")
	data, err := os.ReadFile(installed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(installed, []byte(strings.Replace(string(data), "name: Acme Scanner export", "name: Edited", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, problems, err := Installed(dir); err != nil || len(problems) == 0 {
		t.Fatalf("tampered pack: problems %v err %v", problems, err)
	}
}

func TestRemoveBuiltinAndInstalled(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "scanners")
	if err := Remove(dir, "nessus"); err != ErrBuiltin {
		t.Fatalf("remove builtin = %v", err)
	}
	if _, err := Install(dir, "../../testdata/scanners/acme/pack.yaml", TrustLocal, true); err != nil {
		t.Fatal(err)
	}
	if err := Remove(dir, "acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "acme")); !os.IsNotExist(err) {
		t.Fatalf("files remain: %v", err)
	}
	if err := Remove(dir, "acme"); err == nil {
		t.Fatal("removing an unknown id succeeded")
	}
}
