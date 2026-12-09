package traffic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureTrafficChartConfigCreatesDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config", "trafficchart")
	if err := EnsureTrafficChartConfig(path); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"config trafficchart 'global'", "option enabled '1'", "option dns_iface 'br-lan'", "option fastpath '1'", "option domain_update_days '7'", "option dpi_capture_all_ports '0'", "option netify_apps_file '/etc/netifyd/netify-apps.dat'"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("default config missing %q", want)
		}
	}
	if strings.Contains(string(b), "dpi_risks") {
		t.Fatal("retired dpi_risks option must not be written to new configurations")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("config mode=%#o, want 0644", info.Mode().Perm())
	}
}

func TestEnsureTrafficChartConfigPreservesExistingNonEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trafficchart")
	const original = "config trafficchart 'global'\noption enabled '0'\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureTrafficChartConfig(path); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != original {
		t.Fatalf("existing config changed: %q", string(b))
	}
}

func TestEnsureTrafficChartConfigReplacesEmptyAndRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trafficchart")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureTrafficChartConfig(path); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() == 0 {
		t.Fatalf("empty config was not populated: info=%v err=%v", info, err)
	}

	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := EnsureTrafficChartConfig(link); err == nil {
		t.Fatal("expected symlink config path to be rejected")
	}
	b, err := os.ReadFile(target)
	if err != nil || string(b) != "keep" {
		t.Fatalf("symlink target changed: %q err=%v", b, err)
	}
}

func TestShippedUCIConfigOmitsRetiredDPIRisksOption(t *testing.T) {
	path := filepath.Join("..", "..", "..", "openwrt", "trafficchart.config")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "dpi_risks") {
		t.Fatal("shipped UCI template advertises retired dpi_risks option")
	}
}
