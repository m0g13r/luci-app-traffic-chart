package traffic

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestPrepareServiceClearsAllRuntimeMapsWhenDisabled(t *testing.T) {
	dir := t.TempDir()
	for _, name := range runtimeMapFiles("all") {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("stale"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	apps, err := prepareService(servicePrepareOptions{}, testServiceDeps(dir))
	if err != nil || apps {
		t.Fatalf("prepareService() = apps %v, err %v", apps, err)
	}
	for _, name := range runtimeMapFiles("all") {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("runtime map %s remains (stat err %v)", name, err)
		}
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("disabled cleanup should not remove runtime directory: %v", err)
	}
}

func TestPrepareServiceClearsLegacyAppsMapAndDisabledReaders(t *testing.T) {
	dir := t.TempDir()
	for _, name := range runtimeMapFiles("all") {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("stale"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	apps, err := prepareService(servicePrepareOptions{
		Enabled: true, Apps: true, DNSNames: true, RDNSNames: false,
	}, testServiceDeps(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !apps {
		t.Fatal("native app detection should remain enabled")
	}
	wantRemoved := map[string]bool{
		"apps.map": true, "apps.map.ver": true,
		"dns.map": false, "dns.map.ver": false, "dns.old": false, "dns.old.ver": false,
		"sni.map": false, "sni.map.ver": false,
		"rdns.map": true, "rdns.map.ver": true, "rdns.req": true,
	}
	for name, wantRemove := range wantRemoved {
		_, err := os.Stat(filepath.Join(dir, name))
		removed := os.IsNotExist(err)
		if removed != wantRemove {
			t.Errorf("%s removed=%v, want %v (err=%v)", name, removed, wantRemove, err)
		}
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("runtime directory mode=%#o, want 0700", info.Mode().Perm())
	}
}

func TestPrepareServiceFailsClosedWhenLegacyAppsMapCannotBeRemoved(t *testing.T) {
	deps := testServiceDeps(t.TempDir())
	deps.remove = func(string) error { return errors.New("permission denied") }
	apps, err := prepareService(servicePrepareOptions{Enabled: true, Apps: false}, deps)
	if err == nil || apps {
		t.Fatalf("prepareService() = apps %v, err %v; expected failure", apps, err)
	}
}

func TestPrepareServiceTreatsEmptyLegacyAppsMapDirectoryLikeRMF(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "apps.map"), 0700); err != nil {
		t.Fatal(err)
	}
	apps, err := prepareService(servicePrepareOptions{
		Enabled: true, Apps: false, DNSNames: false, RDNSNames: true,
	}, testServiceDeps(dir))
	if err == nil || apps {
		t.Fatalf("prepareService() = apps %v, err %v; legacy apps.map directory must make rm -f fail", apps, err)
	}
	if info, statErr := os.Stat(filepath.Join(dir, "apps.map")); statErr != nil || !info.IsDir() {
		t.Fatalf("apps.map directory changed after failed cleanup: info=%v err=%v", info, statErr)
	}
}

func TestPrepareServiceDoesNotCreateRuntimeDirectoryWhenDNSAndAppsDisabled(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "not-created")
	apps, err := prepareService(servicePrepareOptions{
		Enabled: true, Apps: false, DNSNames: false, RDNSNames: true,
	}, testServiceDeps(dir))
	if err != nil || apps {
		t.Fatalf("prepareService() = apps %v, err %v", apps, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("runtime directory exists with DNS names and apps disabled (stat err %v)", err)
	}
}

func TestPrepareServiceCreatesRuntimeDirectoryForNativeAppsOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runtime")
	apps, err := prepareService(servicePrepareOptions{
		Enabled: true, Apps: true, DNSNames: false, RDNSNames: false,
	}, testServiceDeps(dir))
	if err != nil || !apps {
		t.Fatalf("prepareService() = apps %v, err %v", apps, err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("native app startup did not prepare shared domain-updater runtime directory: %v", err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("runtime directory mode=%#o, want 0700", info.Mode().Perm())
	}
}

func TestPrepareServiceRejectsMissingRuntimeOperationsForNativeAppsOnly(t *testing.T) {
	deps := testServiceDeps(t.TempDir())
	deps.mkdirAll = nil
	deps.chmod = nil
	apps, err := prepareService(servicePrepareOptions{Enabled: true, Apps: true, DNSNames: false}, deps)
	if err == nil || apps || !strings.Contains(err.Error(), "domain-runtime-directory") {
		t.Fatalf("prepareService() = apps %v, err %v; expected runtime-directory error", apps, err)
	}
}

func TestPrepareServiceCreatesRuntimeDirectoryOnlyForDNSBlock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runtime")
	if _, err := prepareService(servicePrepareOptions{
		Enabled: true, Apps: false, DNSNames: true, RDNSNames: false,
	}, testServiceDeps(dir)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("DNS-enabled startup did not create runtime directory: %v", err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("runtime directory mode=%#o, want 0700", info.Mode().Perm())
	}
}

func testServiceDeps(dir string) servicePrepareDeps {
	return servicePrepareDeps{
		runtimeDir: dir,
		lstat:      os.Lstat,
		remove:     os.Remove,
		mkdirAll:   os.MkdirAll,
		chmod:      os.Chmod,
		logf:       func(string, ...any) {},
	}
}

func TestRuntimeMapGroupsAreDisjoint(t *testing.T) {
	all := map[string]bool{}
	for _, name := range runtimeMapFiles("all") {
		all[name] = true
	}
	var grouped []string
	for _, group := range []string{"apps", "dns", "rdns", "capture"} {
		grouped = append(grouped, runtimeMapFiles(group)...)
	}
	if len(grouped) != len(all) {
		t.Fatalf("groups have %d entries, all has %d", len(grouped), len(all))
	}
	seen := map[string]bool{}
	for _, name := range grouped {
		if seen[name] || !all[name] {
			t.Errorf("unexpected or duplicate grouped map %q", name)
		}
		seen[name] = true
	}
	if !reflect.DeepEqual(seen, all) {
		t.Fatalf("grouped map set differs from all: %v != %v", seen, all)
	}
}

func TestBuildServiceStartupPlanReadsUCIOptionsAndDefaults(t *testing.T) {
	plan, err := buildServiceStartupPlan(map[string]string{
		"enabled":            "yes",
		"apps":               "on",
		"dns_names":          "true",
		"rdns_names":         "off",
		"domain_auto_update": "0",
		"domain_update_days": "14",
	}, testServiceDeps(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	want := serviceStartupPlan{
		Enabled: true, Apps: true, DNSNames: true, RDNSNames: false,
		DomainAutoUpdate: false, DomainUpdateDays: 14,
	}
	if plan != want {
		t.Fatalf("startup plan = %+v, want %+v", plan, want)
	}
}

func TestBuildServiceStartupPlanUsesOpenWrtDefaultsForInvalidValues(t *testing.T) {
	plan, err := buildServiceStartupPlan(map[string]string{
		"enabled":            "not-a-bool",
		"apps":               "invalid",
		"dns_names":          "0",
		"rdns_names":         "1",
		"domain_auto_update": "invalid",
		"domain_update_days": "0",
	}, testServiceDeps(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	want := serviceStartupPlan{
		Enabled: true, Apps: true, DNSNames: false, RDNSNames: true,
		DomainAutoUpdate: true, DomainUpdateDays: 7,
	}
	if plan != want {
		t.Fatalf("startup plan = %+v, want %+v", plan, want)
	}
}

func TestBuildServiceStartupPlanDisablesDataProducersWhenServiceDisabled(t *testing.T) {
	plan, err := buildServiceStartupPlan(map[string]string{"enabled": "0"}, testServiceDeps(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	if plan.Enabled || plan.Apps || plan.DNSNames || plan.RDNSNames {
		t.Fatalf("disabled startup plan retained active producers: %+v", plan)
	}
}

func TestUCIBoolMatchesOpenWrtGetBoolLiteralCaseAndWhitespace(t *testing.T) {
	tests := []struct {
		value    string
		fallback bool
		want     bool
	}{
		{"1", false, true}, {"on", false, true}, {"true", false, true}, {"yes", false, true}, {"enabled", false, true},
		{"0", true, false}, {"off", true, false}, {"false", true, false}, {"no", true, false}, {"disabled", true, false},
		{"ON", false, false}, {"TRUE", false, false}, {"Yes", false, false}, {" on", false, false}, {"on ", false, false}, {" true ", false, false},
		{"", false, false}, {"", true, true}, {"invalid", false, false}, {"invalid", true, true},
	}
	for _, tc := range tests {
		t.Run(tc.value+"/fallback", func(t *testing.T) {
			got := uciBool(map[string]string{"enabled": tc.value}, "enabled", tc.fallback)
			if got != tc.want {
				t.Fatalf("uciBool(%q, fallback=%v)=%v, want %v", tc.value, tc.fallback, got, tc.want)
			}
		})
	}
}

func TestRunServiceStartupCreatesDefaultConfigBeforeReadingIt(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "trafficchart")
	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	t.Setenv("TC_CONF", configPath)
	t.Setenv("TC_RUNTIME_DIR", runtimeDir)

	if err := RunServiceStartup(nil); err != nil {
		t.Fatalf("RunServiceStartup() error = %v", err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("service-startup did not create the default UCI config: %v", err)
	}
	if !strings.Contains(string(data), "config trafficchart 'global'") {
		t.Fatalf("created config does not contain the trafficchart global section: %q", data)
	}
}

func TestUCIBoolMatchesOpenWrtGetBoolUnderBusyBox(t *testing.T) {
	bb := requireBusyBox(t)
	script := `get_bool() {
	local _tmp="$1"
	case "$_tmp" in
		1|on|true|yes|enabled) _tmp=1;;
		0|off|false|no|disabled) _tmp=0;;
		*) _tmp="$2";;
	esac
	echo -n "$_tmp"
}
get_bool "$1" "$2"`
	values := []string{"1", "on", "true", "yes", "enabled", "0", "off", "false", "no", "disabled", "ON", "TRUE", "Yes", " on", "on ", " true ", "", "unset", "01"}
	for _, raw := range values {
		for _, fallback := range []bool{false, true} {
			fallbackDigit := "0"
			if fallback {
				fallbackDigit = "1"
			}
			cmd := exec.Command(bb, "sh", "-c", script, "sh", raw, fallbackDigit)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("BusyBox get_bool(%q, %q): %v", raw, fallbackDigit, err)
			}
			want := "0"
			if uciBool(map[string]string{"enabled": raw}, "enabled", fallback) {
				want = "1"
			}
			if string(out) != want {
				t.Errorf("Go get_bool(%q, fallback=%q)=%q; BusyBox reference=%q", raw, fallbackDigit, want, out)
			}
		}
	}
}

func TestPrepareServiceEmptyLegacyAppsMapDirectoryMatchesBusyBoxRMF(t *testing.T) {
	bb := requireBusyBox(t)
	root := t.TempDir()
	shellTarget := filepath.Join(root, "shell-apps.map")
	goTarget := filepath.Join(root, "apps.map")
	if err := os.Mkdir(shellTarget, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(goTarget, 0700); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(bb, "rm", "-f", shellTarget).Run(); err == nil {
		t.Fatal("BusyBox rm -f unexpectedly removed an empty directory")
	}
	apps, err := prepareService(servicePrepareOptions{Enabled: true, Apps: false}, testServiceDeps(root))
	if err == nil || apps {
		t.Fatalf("Go startup cleanup = apps %v, err %v; want rm -f failure", apps, err)
	}
	if info, statErr := os.Stat(goTarget); statErr != nil || !info.IsDir() {
		t.Fatalf("Go cleanup changed empty apps.map directory: info=%v err=%v", info, statErr)
	}
}
