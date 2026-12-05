package traffic

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func busyBoxStubDir(t *testing.T, bb string, applets ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, a := range applets {
		if err := os.Symlink(bb, filepath.Join(dir, a)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// split(line, fields, /[[:space:]]+/) as used by mount_is_exact() in trafficchart-agg.
func TestAWKSplitSpaceRegexMatchesBusyBoxSplit(t *testing.T) {
	bb := requireBusyBox(t)
	cases := []string{
		"", " ", "a", "a b", " a b", "a b ", "  a \t b  ", "dev /mnt/x ext4 rw 0 0",
		"a\u00a0b /mnt/x", "a\u0085b c", "\ta", "a\t", "x\v/mnt/y z", "a\fb",
	}
	for _, line := range cases {
		cmd := exec.Command(bb, "awk", `{ n = split($0, f, /[[:space:]]+/); printf "%d", n; for (i = 1; i <= n; i++) printf "|%s", f[i]; printf "\n" }`)
		cmd.Env = []string{}
		cmd.Stdin = strings.NewReader(line + "\n")
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		got := awkSplitSpaceRegex(line)
		var sb strings.Builder
		sb.WriteString(strings.TrimSpace(string(rune('0' + len(got)))))
		for _, f := range got {
			sb.WriteString("|" + f)
		}
		if want := strings.TrimSuffix(string(out), "\n"); sb.String() != want {
			t.Errorf("awkSplitSpaceRegex(%q)=%q, BusyBox split=%q", line, sb.String(), want)
		}
	}
}

// Shell reference for the required-mount derivation of trafficchart-agg:
// candidates from `awk '{ print $2 }' /proc/mounts | grep -E '^/[A-Za-z0-9._/-]+$'`,
// then every candidate that contains the target; the longest wins.
func TestRequiredMountFromProcMountsMatchesShippedPipeline(t *testing.T) {
	bb := requireBusyBox(t)
	stubs := busyBoxStubDir(t, bb, "awk", "grep", "sort")
	cases := []struct{ name, mounts, target string }{
		{"plain", "/dev/a /mnt/a ext4 rw 0 0\n/dev/b /mnt/a/b ext4 rw 0 0\n", "/mnt/a/b/data"},
		{"NBSP in mountpoint is not split", "/dev/a /mnt/a\u00a0b ext4 rw 0 0\n", "/mnt/a/data"},
		{"NEL in mountpoint is not split", "/dev/a /mnt/a\u0085b ext4 rw 0 0\n", "/mnt/a/data"},
		{"leading blank keeps awk fields", "  /dev/a /mnt/a ext4\n", "/mnt/a/x"},
		{"single field line", "/mnt/a\n/dev/b /mnt/b ext4\n", "/mnt/a/x"},
		{"tab separated", "/dev/a\t/mnt/a\text4\n", "/mnt/a/x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mounts := writeFixtureFile(t, dir, "mounts", tc.mounts)
			script := `cands=$(awk '{ print $2 }' "$M" | grep -E '^/[A-Za-z0-9._/-]+$' | sort -u)
best=""
for m in $cands; do
  case "$T" in "$m"|"$m"/*) [ ${#m} -gt ${#best} ] && best="$m" ;; esac
done
printf '%s' "$best"
`
			cmd := exec.Command(bb, "sh", "-c", script)
			cmd.Env = []string{"PATH=" + stubs, "M=" + mounts, "T=" + tc.target}
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			if got := requiredMountForTargetFrom(tc.target, tc.mounts, nil, nil); got != string(out) {
				t.Fatalf("requiredMountForTargetFrom=%q, shipped pipeline=%q", got, out)
			}
		})
	}
}

func TestIsExactMountInMatchesShippedMountIsExact(t *testing.T) {
	bb := requireBusyBox(t)
	cases := []struct{ name, mounts, want string }{
		{"plain", "/dev/a /mnt/a ext4 rw\n", "/mnt/a"},
		{"leading blank shifts field", " /mnt/a ext4 rw\n", "/mnt/a"},
		{"leading blank second", " /dev/a /mnt/a ext4\n", "/mnt/a"},
		{"NBSP not a separator", "/dev/a\u00a0/mnt/a ext4\n", "/mnt/a"},
		{"tab", "/dev/a\t/mnt/a\text4\n", "/mnt/a"},
		{"no match", "/dev/a /mnt/b ext4\n", "/mnt/a"},
		{"trailing CR", "/dev/a /mnt/a\r\n", "/mnt/a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mounts := writeFixtureFile(t, dir, "mounts", tc.mounts)
			script := `awk -v path="$W" 'BEGIN { found = 0; while ((getline line < M) > 0) { split(line, fields, /[[:space:]]+/); if (fields[2] == path) { found = 1; break } } close(M); print found }'`
			cmd := exec.Command(bb, "sh", "-c", strings.Replace(script, "BEGIN {", "BEGIN { M = ENVIRON[\"M\"];", 1))
			cmd.Env = []string{"PATH=" + busyBoxStubDir(t, bb, "awk"), "W=" + tc.want, "M=" + mounts}
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			want := strings.TrimSpace(string(out)) == "1"
			if got := isExactMountIn(tc.mounts, tc.want); got != want {
				t.Fatalf("isExactMountIn=%v, shipped mount_is_exact=%v", got, want)
			}
		})
	}
}

func TestReadRSSKBMatchesShippedSedExpression(t *testing.T) {
	bb := requireBusyBox(t)
	stubs := busyBoxStubDir(t, bb, "sed")
	cases := []struct{ name, status string }{
		{"kernel format", "Name:\tx\nVmRSS:\t  1234 kB\nThreads:\t1\n"},
		{"no blank", "VmRSS:1234 kB\n"},
		{"trailing garbage", "VmRSS:\t12abc\n"},
		{"no digits then valid", "VmRSS:\tabc\nVmRSS:\t77 kB\n"},
		{"absent", "Name:\tx\n"},
		{"NBSP is not blank", "VmRSS:\u00a0 55 kB\n"},
		{"CR blank", "VmRSS:\r5 kB\n"},
		{"indented key", " VmRSS:\t5 kB\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			status := writeFixtureFile(t, dir, "status", tc.status)
			cmd := exec.Command(bb, "sh", "-c", `rss=$(sed -n 's/^VmRSS:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$S" | sed -n 1p); printf '%s' "$rss"`)
			cmd.Env = []string{"PATH=" + stubs, "S=" + status}
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			got, ok := readRSSKB(status)
			gotText := ""
			if ok {
				gotText = strings.TrimSpace(strings.Join(strings.Fields(itoa(got)), ""))
			}
			if gotText != string(out) {
				t.Fatalf("readRSSKB=%q ok=%v, shipped sed=%q", gotText, ok, out)
			}
		})
	}
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	return string(b)
}

// The proxy-port loop of trafficchart-capture:
//
//	for p in $ATTR_PORTS; do ... done
//
// splits with the default shell IFS (space, tab, newline only).
func TestCaptureProxyPortsMatchShippedShellLoop(t *testing.T) {
	bb := requireBusyBox(t)
	stubs := busyBoxStubDir(t, bb, "sed")
	cases := []string{
		"443", "443 8443", "443\t8443\n993", "0443 00 +443 443x", "443\r", "443\u00a08443",
		"8443\u0085993", "65536 99999999999999999999 443", "0000000000443", "80 22 8883",
		"443,8443", "443;993", "", "   ",
	}
	for _, raw := range cases {
		script := `SNI_PORTS="443 8443 9443 4443 7443 2053 2083 2087 2096 465 587 993 995 143 6697 8883"
proxy_ports=""
for p in $ATTR_PORTS; do
    case "$p" in ''|*[!0-9]*) continue ;; esac
    p=$(printf '%s' "$p" | sed 's/^0*//')
    [ -n "$p" ] || continue
    [ "$p" -ge 1 ] 2>/dev/null && [ "$p" -le 65535 ] 2>/dev/null || continue
    case " $SNI_PORTS " in *" $p "*) ;; *) continue ;; esac
    case " $proxy_ports " in *" $p "*) ;; *) proxy_ports="${proxy_ports}${proxy_ports:+ }$p" ;; esac
done
printf '%s' "$proxy_ports"
`
		cmd := exec.Command(bb, "sh", "-c", script)
		cmd.Env = []string{"PATH=" + stubs, "ATTR_PORTS=" + raw}
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		shellSet := map[string]bool{}
		for _, p := range strings.Fields(string(out)) {
			shellSet[p] = true
		}
		var want []string
		for _, p := range captureSNIList { // the Go helper emits in SNI-list order
			if shellSet[p] {
				want = append(want, p)
			}
		}
		got := captureProxyPorts(raw)
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("captureProxyPorts(%q)=%q, shipped loop=%q", raw, got, want)
		}
	}
}

// l2_load()/hm_load() read the calibration ring with split(l, a, " ").
func TestCalibrationLineSplitMatchesBusyBoxSplitSpace(t *testing.T) {
	bb := requireBusyBox(t)
	cases := []string{
		"L2CAL 1 2 0 1.5 2.0", "L2CAL 1 2 0 1.5 2.0\u00a0", "L2CAL 1 2 0 1.5\u00a02.0",
		"L2CAL\t1\t1\t0\t1.5", "  L2CAL 1 1 0 1.5  ", "L2CAL 1 1 0 1.5\u0085",
	}
	for _, line := range cases {
		cmd := exec.Command(bb, "awk", `{ n = split($0, a, " "); printf "%d", n; for (i = 1; i <= n; i++) printf "|%s", a[i]; printf "\n" }`)
		cmd.Env = []string{}
		cmd.Stdin = strings.NewReader(line + "\n")
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		got := awkFields(line)
		s := itoa(uint64(len(got)))
		for _, f := range got {
			s += "|" + f
		}
		if want := strings.TrimSuffix(string(out), "\n"); s != want {
			t.Errorf("awkFields(%q)=%q, BusyBox split(l,a,\" \")=%q", line, s, want)
		}
	}
}
