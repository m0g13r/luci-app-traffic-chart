package traffic

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReadFstabMountTargetsUsesUCIParser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fstab")
	content := `config mount 'usb'
 option target '/mnt/USB-Disk' # removable disk

config mount 'quoted'
 option target "/media/storage"

config mount 'invalid'
 option target '/mnt/disk with spaces'

config mount 'escaped'
 option target '/mnt/disk\\040with\\040spaces'

config swap 'swap0'
 option target '/mnt/swap'

config mount 'bad'
 option target '/mnt/not\'closed
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got := readFstabMountTargets(path)
	want := []string{"/mnt/USB-Disk", "/media/storage", "/mnt/swap"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("readFstabMountTargets=%q want %q", got, want)
	}
}

func TestReadFstabMountTargetsDoesNotTruncateAfterLongUCIValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fstab")
	content := "config mount 'large'\n option comment '" + strings.Repeat("x", 70*1024) + "'\n" +
		"config mount 'disk'\n option target '/mnt/disk'\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got := readFstabMountTargets(path)
	if !reflect.DeepEqual(got, []string{"/mnt/disk"}) {
		t.Fatalf("readFstabMountTargets=%q, want [/mnt/disk]", got)
	}
}

func TestReadEtcFstabTargetsMatchesLegacyFieldAndPathFilter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fstab")
	content := `# comment
UUID=abc /mnt/usb ext4 defaults 0 2
/dev/sda1 /mnt/disk-name ext4 defaults 0 2
/dev/sdb1 /mnt/disk\\040with\\040spaces ext4 defaults 0 2
/dev/sdc1 relative ext4 defaults 0 2
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got := readEtcFstabTargets(path)
	want := []string{"/mnt/usb", "/mnt/disk-name"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("readEtcFstabTargets=%q want %q", got, want)
	}
}

func TestRequiredMountForTargetChoosesLongestContainingMount(t *testing.T) {
	proc := "" +
		"/dev/root / ext4 rw 0 0\n" +
		"/dev/sda1 /mnt ext4 rw 0 0\n" +
		"/dev/sdb1 /mnt/storage ext4 rw 0 0\n" +
		"/dev/sdc1 /mnt/storage-old ext4 rw 0 0\n" +
		"/dev/sdd1 /mnt/escaped\\040space ext4 rw 0 0\n"
	got := requiredMountForTargetFrom("/mnt/storage/traffic-chart", proc, nil, []string{"/mnt/fstab", "/mnt/storage"})
	if got != "/mnt/storage" {
		t.Fatalf("required mount=%q want /mnt/storage", got)
	}
	if got := requiredMountForTargetFrom("/mnt/storage-old/archive", proc, nil, nil); got != "/mnt/storage-old" {
		t.Fatalf("prefix-neighbor mount=%q want /mnt/storage-old", got)
	}
	if got := requiredMountForTargetFrom("/mnt/other/archive", proc, nil, nil); got != "/mnt" {
		t.Fatalf("enclosing mount=%q want /mnt", got)
	}
}

func TestIsExactMountUsesLiteralMountField(t *testing.T) {
	proc := "/dev/sda1 /mnt/share.disk ext4 rw 0 0\n/dev/sdb1 /mnt/shareXdisk ext4 rw 0 0\n"
	if !isExactMountIn(proc, "/mnt/share.disk") {
		t.Fatal("exact mount point was not found")
	}
	if isExactMountIn(proc, "/mnt/share-disk") {
		t.Fatal("different mount point was accepted")
	}
	if isExactMountIn(proc, "/mnt/share/disk") {
		t.Fatal("child path was accepted as an exact mount point")
	}
}

func TestValidMountCandidateMatchesLegacyAlphabet(t *testing.T) {
	for _, valid := range []string{"/mnt/usb", "/media/USB_1", "/tmp/mnt/disk-2", "/etc/trafficchart.data"} {
		if !validMountCandidate(valid) {
			t.Errorf("valid mount candidate rejected: %q", valid)
		}
	}
	for _, invalid := range []string{"", "relative", "/mnt/has space", "/mnt/escaped\\040space", "/mnt/a:b", "/mnt/a\\tb"} {
		if validMountCandidate(invalid) {
			t.Errorf("invalid mount candidate accepted: %q", invalid)
		}
	}
}

func TestReadFstabMountTargetsIgnoresOrphanOptions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fstab")
	content := "option target '/mnt/orphan'\nconfig mount 'disk'\n option target '/mnt/disk'\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got := readFstabMountTargets(path)
	want := []string{"/mnt/disk"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("targets=%q want %q", got, want)
	}
}
