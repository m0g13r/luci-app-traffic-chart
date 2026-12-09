package traffic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigLogsAutomaticallyAnnouncedDHCPResolvers(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	trace := filepath.Join(root, "logger-args")
	logger := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$TRACE\"\n"
	if err := os.WriteFile(filepath.Join(bin, "logger"), []byte(logger), 0700); err != nil {
		t.Fatal(err)
	}
	dhcp := filepath.Join(root, "dhcp")
	config := "config dhcp 'lan'\n" +
		" option dhcp_option '6,1.1.1.1,2001:DB8::1'\n" +
		" option dns '9.9.9.9'\n"
	if err := os.WriteFile(dhcp, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", bin)
	t.Setenv("TRACE", trace)
	t.Setenv("TC_CONF", filepath.Join(root, "missing-trafficchart"))
	t.Setenv("DHCP_CONF", dhcp)
	t.Setenv("DNS_AUTO_RESOLVERS", "1")
	t.Setenv("DNS_RESOLVERS", "")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("OUT_DIR", filepath.Join(root, "out"))
	t.Setenv("PERSIST_DIR", "")
	t.Setenv("PERSIST_DIR_5M", "")
	t.Setenv("PERSIST_DIR_1H", "")
	t.Setenv("PERSIST_DIR_1D", "")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	wantArgs := "-t\ntrafficchart\nDNS resolvers announced by DHCP: 1.1.1.1 2001:DB8::1 9.9.9.9 \n"
	gotArgs, err := os.ReadFile(trace)
	if err != nil {
		t.Fatalf("read logger trace: %v", err)
	}
	if string(gotArgs) != wantArgs {
		t.Fatalf("logger arguments = %q, want %q", gotArgs, wantArgs)
	}
	if !containsAllStrings(cfg.DNSResolvers,
		"1.1.1.1",
		"9.9.9.9",
		"2001:0db8:0000:0000:0000:0000:0000:0001",
	) {
		t.Fatalf("LoadConfig DNSResolvers = %#v; automatic addresses were not added", cfg.DNSResolvers)
	}
}

func TestLoadConfigDoesNotLogDHCPResolversWhenDetectionDisabled(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	trace := filepath.Join(root, "logger-args")
	logger := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$TRACE\"\n"
	if err := os.WriteFile(filepath.Join(bin, "logger"), []byte(logger), 0700); err != nil {
		t.Fatal(err)
	}
	dhcp := filepath.Join(root, "dhcp")
	if err := os.WriteFile(dhcp, []byte("config dhcp 'lan'\n option dhcp_option '6,1.1.1.1'\n"), 0600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", bin)
	t.Setenv("TRACE", trace)
	t.Setenv("TC_CONF", filepath.Join(root, "missing-trafficchart"))
	t.Setenv("DHCP_CONF", dhcp)
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("OUT_DIR", filepath.Join(root, "out"))
	t.Setenv("PERSIST_DIR", "")
	t.Setenv("PERSIST_DIR_5M", "")
	t.Setenv("PERSIST_DIR_1H", "")
	t.Setenv("PERSIST_DIR_1D", "")

	if _, err := LoadConfig(); err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if _, err := os.Stat(trace); !os.IsNotExist(err) {
		t.Fatalf("logger trace exists despite DNS_AUTO_RESOLVERS=0 (stat err=%v)", err)
	}
}

func containsAllStrings(values []string, want ...string) bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[value] = true
	}
	for _, value := range want {
		if !set[value] {
			return false
		}
	}
	return true
}
