package traffic

import (
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

// TestAWKFieldsMatchBusyBoxDefaultFS compares awkFields with `NF`/`$i` of the
// local BusyBox awk. CR/VT/FF fixtures are version dependent (see
// awkDefaultFSSpace) and are only compared when the local awk keeps them in
// the field like the pinned v1.37.0 behaviour.
func TestAWKFieldsMatchBusyBoxDefaultFS(t *testing.T) {
	bb := requireBusyBox(t)
	cases := []string{
		"",
		"   ",
		"a b",
		"  a \t b  ",
		"a\u00a0b /mnt/x ext4",
		"/dev/sda1\u0085/mnt/x ext4",
		"a\u2003b c",
		"\tleading",
		"trailing\t",
	}
	// Target: BusyBox v1.36.1 (OpenWrt 24.10), which splits default-FS fields at
	// CR/VT/FF. A v1.37.0 awk keeps them in the field, so skip the fixtures there.
	if busyBoxAWKDefaultFSSplitsCRVT(t, bb) {
		cases = append(cases, "a\rb c", "a\vb c", "a\fb c", "x\r")
	} else {
		t.Logf("local BusyBox awk keeps CR/VT/FF inside fields (v1.37.0); those fixtures encode v1.36.1 and are skipped")
	}
	for _, line := range cases {
		cmd := exec.Command(bb, "awk", `{ for (i = 1; i <= NF; i++) printf "%s\n", $i }`)
		cmd.Stdin = strings.NewReader(line + "\n")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("busybox awk: %v", err)
		}
		var want []string
		if len(out) > 0 {
			want = strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
		}
		if got := awkFields(line); !reflect.DeepEqual(got, want) {
			t.Errorf("awkFields(%q)=%q, BusyBox awk=%q", line, got, want)
		}
	}
}

func TestReadEtcFstabTargetsUsesAWKFields(t *testing.T) {
	dir := t.TempDir()
	path := writeFixtureFile(t, dir, "fstab", "# c\n/dev/a\u00a0b /mnt/x ext4\n/dev/sda1\u0085/mnt/y ext4\n/dev/c /mnt/z ext4\n#/dev/d /mnt/w\n")
	got := readEtcFstabTargets(path)
	// Reference: awk '$1 !~ /^#/ && NF >= 2 { print $2 }'
	want := []string{"/mnt/x", "ext4", "/mnt/z"}
	var filtered []string
	for _, w := range want {
		if validMountCandidate(w) {
			filtered = append(filtered, w)
		}
	}
	if !reflect.DeepEqual(got, filtered) {
		t.Fatalf("readEtcFstabTargets=%q want %q", got, filtered)
	}
}
