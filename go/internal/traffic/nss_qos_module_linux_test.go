//go:build linux

package traffic

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func TestNSSModuleIndexLoadsDependenciesBeforeNSSIFB(t *testing.T) {
	root := t.TempDir()
	sysfsRoot := filepath.Join(t.TempDir(), "module")
	files := map[string][]byte{
		"kernel/extra/nss-common.ko": []byte("common image"),
		"kernel/extra/nss-dp.ko":     []byte("dp image"),
	}
	for path, image := range files {
		fullPath := filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullPath, image, 0600); err != nil {
			t.Fatal(err)
		}
	}

	compressedPath := filepath.Join(root, "kernel/extra/nss-ifb.ko.gz")
	if err := os.MkdirAll(filepath.Dir(compressedPath), 0755); err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write([]byte("ifb image")); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(compressedPath, compressed.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}

	dep := "kernel/extra/nss-common.ko:\n" +
		"kernel/extra/nss-dp.ko: kernel/extra/nss-common.ko\n" +
		"kernel/extra/nss-ifb.ko.gz: kernel/extra/nss-dp.ko\n"
	if err := os.WriteFile(filepath.Join(root, "modules.dep"), []byte(dep), 0600); err != nil {
		t.Fatal(err)
	}

	var loaded []string
	load := func(path string, image []byte) error {
		name := nssModuleNameFromPath(path)
		loaded = append(loaded, name)
		if err := os.MkdirAll(filepath.Join(sysfsRoot, name), 0755); err != nil {
			return err
		}
		want := map[string]string{
			"nss_common": "common image",
			"nss_dp":     "dp image",
			"nss_ifb":    "ifb image",
		}
		if string(image) != want[name] {
			t.Fatalf("loaded image for %s = %q, want %q", name, image, want[name])
		}
		return nil
	}

	if err := ensureNSSIFBModuleLoadedAt(root, sysfsRoot, load); err != nil {
		t.Fatal(err)
	}
	wantOrder := []string{"nss_common", "nss_dp", "nss_ifb"}
	if !reflect.DeepEqual(loaded, wantOrder) {
		t.Fatalf("module load order = %v, want %v", loaded, wantOrder)
	}

	// A second ensure must respect sysfs state and not reload already loaded
	// dependencies or the target module.
	if err := ensureNSSIFBModuleLoadedAt(root, sysfsRoot, load); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded, wantOrder) {
		t.Fatalf("second ensure unexpectedly reloaded modules: %v", loaded)
	}
}

func TestNSSModuleLoadOrderRejectsCyclesAndMissingDependencies(t *testing.T) {
	for _, tc := range []struct {
		name string
		dep  string
		want string
	}{
		{
			name: "cycle",
			dep: "kernel/a.ko: kernel/b.ko\n" +
				"kernel/b.ko: kernel/a.ko\n" +
				"kernel/nss-ifb.ko: kernel/a.ko\n",
			want: "cyclic",
		},
		{
			name: "missing dependency entry",
			dep:  "kernel/nss-ifb.ko: kernel/missing.ko\n",
			want: "missing from",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, rel := range []string{"kernel/a.ko", "kernel/b.ko", "kernel/nss-ifb.ko"} {
				fullPath := filepath.Join(root, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(fullPath, []byte("image"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, "modules.dep"), []byte(tc.dep), 0600); err != nil {
				t.Fatal(err)
			}
			index, err := readNSSModuleIndex(root)
			if err != nil {
				t.Fatal(err)
			}
			target, err := index.findNSSIFBModule()
			if err != nil {
				t.Fatal(err)
			}
			_, err = index.loadOrder(target)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("loadOrder() error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestNSSModuleIndexRejectsEscapingDependencyPath(t *testing.T) {
	root := t.TempDir()
	dep := "kernel/nss-ifb.ko: ../outside.ko\n"
	if err := os.WriteFile(filepath.Join(root, "modules.dep"), []byte(dep), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readNSSModuleIndex(root); err == nil || !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("readNSSModuleIndex() error = %v, want path-escape rejection", err)
	}
}

func TestNSSModuleDepPathUnescapesDepmodSpaces(t *testing.T) {
	got, err := cleanNSSModuleRelativePath(unescapeNSSModuleDepPath(`kernel/drivers/name\x20with\x20space.ko`))
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Join("kernel", "drivers", "name with space.ko") {
		t.Fatalf("decoded module path = %q", got)
	}
}

func TestNSSModuleAlreadyLoadedDoesNotRequireModulesDep(t *testing.T) {
	root := filepath.Join(t.TempDir(), "missing-modules")
	sysfsRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sysfsRoot, "nss_ifb"), 0755); err != nil {
		t.Fatal(err)
	}
	called := false
	load := func(string, []byte) error {
		called = true
		return nil
	}
	if err := ensureNSSIFBModuleLoadedAt(root, sysfsRoot, load); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("already loaded nss_ifb unexpectedly invoked init_module")
	}
}

func TestNSSQoSModuleDeviceParameterWriteIsBestEffortLikeShell(t *testing.T) {
	var calls []string
	var stderr bytes.Buffer
	writeErr := &os.PathError{Op: "open", Path: "/sys/module/nss_ifb/parameters/nss_dev_name", Err: syscall.EISDIR}
	err := ensureNSSQoSModule(
		"eth0",
		func() error {
			calls = append(calls, "load")
			return nil
		},
		func(iface string) error {
			calls = append(calls, "set:"+iface)
			return writeErr
		},
		&stderr,
	)
	if err != nil {
		t.Fatalf("parameter write error must not abort SQM preparation: %v", err)
	}
	if got, want := stderr.String(), "sh: can't create /sys/module/nss_ifb/parameters/nss_dev_name: Is a directory\n"; got != want {
		t.Fatalf("redirect diagnostic = %q, want %q", got, want)
	}
	if !reflect.DeepEqual(calls, []string{"load", "set:eth0"}) {
		t.Fatalf("module preparation calls = %v", calls)
	}
}

func TestSetNSSIFBDeviceMatchesPrintfRedirectBytes(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("BusyBox is required for the sysfs redirect byte comparison")
	}
	reference, err := os.ReadFile(filepath.Join("..", "..", "..", "traffic-chart_original", "nss-trafficchart.qos"))
	if err != nil {
		t.Fatal(err)
	}
	const original = `printf '%s' "${IFACE}" > /sys/module/nss_ifb/parameters/nss_dev_name`
	if !strings.Contains(string(reference), original) {
		t.Fatal("original nss_dev_name printf redirect not found")
	}

	root := t.TempDir()
	shellTarget := filepath.Join(root, "shell", "nss_dev_name")
	goSysfsRoot := filepath.Join(root, "go", "module")
	goTarget := filepath.Join(goSysfsRoot, "nss_ifb", "parameters", "nss_dev_name")
	for _, target := range []string{shellTarget, goTarget} {
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		// A shell `> target` truncates a pre-existing regular file before printf.
		if err := os.WriteFile(target, []byte("previous-interface-name"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	command := strings.Replace(original, "/sys/module/nss_ifb/parameters/nss_dev_name", shellQuote(shellTarget), 1)
	script := "IFACE=eth0.100\n" + command + "\n"
	cmd := exec.Command(busybox, "sh", "-c", script)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("original BusyBox redirect failed: %v; output=%q", err, output)
	}
	shellBytes, err := os.ReadFile(shellTarget)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("NSS_MODULE_SYSFS_ROOT", goSysfsRoot)
	if err := setNSSIFBDevice("eth0.100"); err != nil {
		t.Fatal(err)
	}
	goBytes, err := os.ReadFile(goTarget)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(goBytes, shellBytes) {
		t.Fatalf("nss_dev_name bytes differ: Go=%q BusyBox=%q", goBytes, shellBytes)
	}
	if string(goBytes) != "eth0.100" {
		t.Fatalf("nss_dev_name bytes = %q, want exact printf payload %q (no newline, no stale suffix)", goBytes, "eth0.100")
	}
}

func TestNSSQoSModuleLoadFailureRemainsFatal(t *testing.T) {
	loadErr := os.ErrNotExist
	setCalled := false
	var stderr bytes.Buffer
	err := ensureNSSQoSModule(
		"eth0",
		func() error { return loadErr },
		func(string) error { setCalled = true; return nil },
		&stderr,
	)
	if !errors.Is(err, loadErr) {
		t.Fatalf("module load error = %v, want %v", err, loadErr)
	}
	if setCalled {
		t.Fatal("device parameter was written after module load failed")
	}
	if stderr.Len() != 0 {
		t.Fatalf("module load failure unexpectedly emitted parameter redirect diagnostic: %q", stderr.String())
	}
}

func TestNSSQoSModuleParameterRedirectContinuesInOriginalBusyBoxShell(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("BusyBox is required for the SQM shell reference")
	}
	reference, err := os.ReadFile(filepath.Join("..", "..", "..", "traffic-chart_original", "nss-trafficchart.qos"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(reference)
	const original = `printf '%s' "${IFACE}" > /sys/module/nss_ifb/parameters/nss_dev_name`
	if !strings.Contains(source, original) {
		t.Fatal("original sqm_prepare_script device-parameter write not found")
	}
	badTarget := t.TempDir()
	command := strings.Replace(original, "/sys/module/nss_ifb/parameters/nss_dev_name", `"${TEST_NSS_DEV_NAME}"`, 1)
	script := "IFACE=eth0\nTEST_NSS_DEV_NAME='" + badTarget + "'\n" + command + "\nprintf 'continued\\n'\n"
	cmd := exec.Command(busybox, "sh", "-c", script)
	output, runErr := cmd.CombinedOutput()
	if runErr != nil {
		t.Fatalf("original parameter assignment made the shell exit: %v; output=%q", runErr, output)
	}
	want := "sh: can't create " + badTarget + ": Is a directory\ncontinued\n"
	if string(output) != want {
		t.Fatalf("original ash output = %q, want %q", output, want)
	}
}

func TestNSSQoSModuleParameterWriteAfterOpenIsSilentLikeBusyBoxPrintf(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("BusyBox is required for the SQM shell reference")
	}
	const target = "/dev/full"
	script := "IFACE=eth0\n" + `printf '%s' "${IFACE}" > ` + target + "\nprintf 'continued\\n'\n"
	cmd := exec.Command(busybox, "sh", "-c", script)
	shellOutput, runErr := cmd.CombinedOutput()
	if runErr != nil {
		t.Fatalf("BusyBox printf to %s failed: %v; output=%q", target, runErr, shellOutput)
	}

	var stderr bytes.Buffer
	goErr := ensureNSSQoSModule(
		"eth0",
		func() error { return nil },
		func(string) error {
			return &os.PathError{Op: "write", Path: target, Err: syscall.EIO}
		},
		&stderr,
	)
	if goErr != nil {
		t.Fatalf("Go treated post-open sysfs write error as fatal: %v", goErr)
	}
	goOutput := append([]byte(stderr.String()), []byte("continued\n")...)
	if !bytes.Equal(goOutput, shellOutput) {
		t.Fatalf("post-open write output differs from BusyBox: Go=%q shell=%q", goOutput, shellOutput)
	}
}

func TestNSSModuleIndexReadsOpenWrtModInfoWithoutModulesDep(t *testing.T) {
	root := t.TempDir()
	sysfsRoot := filepath.Join(t.TempDir(), "sys-module")
	fixtures := map[string]string{
		"kernel/extra/nss-common.ko": "f0VMRgIBAQAAAAAAAAAAAAEAPgABAAAAAAAAAAAAAAAAAAAAAAAAAHAAAAAAAAAAAAAAAEAAAAAAAEAABgAFAGRlcGVuZHM9LQAALnNoc3RydGFiAC50ZXh0AC5kYXRhAC5ic3MALm1vZGluZm8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAALAAAAAQAAAAYAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAEQAAAAEAAAADAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAABcAAAAIAAAAAwAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAcAAAAAQAAAAIAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAoAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAQAAAAMAAAAAAAAAAAAAAAAAAAAAAAAASgAAAAAAAAAlAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAA==",
		"kernel/extra/nss-dp.ko":     "f0VMRgIBAQAAAAAAAAAAAAEAPgABAAAAAAAAAAAAAAAAAAAAAAAAAHgAAAAAAAAAAAAAAEAAAAAAAEAABgAFAGRlcGVuZHM9bnNzX2NvbW1vbgAALnNoc3RydGFiAC50ZXh0AC5kYXRhAC5ic3MALm1vZGluZm8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAsAAAABAAAABgAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAARAAAAAQAAAAMAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAFwAAAAgAAAADAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAABwAAAABAAAAAgAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAEwAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAwAAAAAAAAAAAAAAAAAAAAAAAABTAAAAAAAAACUAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAA",
		"kernel/extra/nss-ifb.ko.gz": "f0VMRgIBAQAAAAAAAAAAAAEAPgABAAAAAAAAAAAAAAAAAAAAAAAAAHgAAAAAAAAAAAAAAEAAAAAAAEAABgAFAGRlcGVuZHM9bnNzX2RwAAAuc2hzdHJ0YWIALnRleHQALmRhdGEALmJzcwAubW9kaW5mbwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAsAAAABAAAABgAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAARAAAAAQAAAAMAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAFwAAAAgAAAADAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAABwAAAABAAAAAgAAAAAAAAAAAAAAAAAAAEAAAAAAAAAADwAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAwAAAAAAAAAAAAAAAAAAAAAAAABPAAAAAAAAACUAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAA",
	}
	for relative, encoded := range fixtures {
		image, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatalf("decode fixture %s: %v", relative, err)
		}
		path := filepath.Join(root, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(path, ".gz") {
			var compressed bytes.Buffer
			writer := gzip.NewWriter(&compressed)
			if _, err := writer.Write(image); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			image = compressed.Bytes()
		}
		if err := os.WriteFile(path, image, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "modules.dep")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("test requires missing modules.dep, stat error=%v", err)
	}

	var loaded []string
	load := func(path string, image []byte) error {
		name := nssModuleNameFromPath(path)
		loaded = append(loaded, name)
		dependencies, err := parseNSSModuleDependencies(image)
		if err != nil {
			return err
		}
		want := map[string][]string{
			"nss_common": nil,
			"nss_dp":     {"nss_common"},
			"nss_ifb":    {"nss_dp"},
		}
		if !reflect.DeepEqual(dependencies, want[name]) {
			t.Fatalf(".modinfo dependencies for %s = %v, want %v", name, dependencies, want[name])
		}
		return os.MkdirAll(filepath.Join(sysfsRoot, name), 0755)
	}
	if err := ensureNSSIFBModuleLoadedAt(root, sysfsRoot, load); err != nil {
		t.Fatal(err)
	}
	wantOrder := []string{"nss_common", "nss_dp", "nss_ifb"}
	if !reflect.DeepEqual(loaded, wantOrder) {
		t.Fatalf("OpenWrt .modinfo load order = %v, want %v", loaded, wantOrder)
	}
}
