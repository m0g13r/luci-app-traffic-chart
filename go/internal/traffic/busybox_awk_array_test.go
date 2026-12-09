package traffic

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runBusyBoxAWK(t *testing.T, source string) []string {
	t.Helper()
	var busybox string
	var err error
	for _, candidate := range []string{"busybox", "/usr/lib/initcpio/busybox"} {
		if bb, lookErr := exec.LookPath(candidate); lookErr == nil {
			busybox = bb
			err = nil
			break
		} else {
			err = lookErr
		}
	}
	if err != nil || busybox == "" {
		t.Skipf("BusyBox is unavailable; BusyBox-specific hash-walk differential skipped: %v", err)
	}
	path := filepath.Join(t.TempDir(), "reference.awk")
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command(busybox, "awk", "-f", path).CombinedOutput()
	if err != nil {
		t.Fatalf("run BusyBox awk: %v\n%s", err, output)
	}
	text := strings.TrimSpace(string(output))
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func TestBusyBoxAWKArrayMatchesHashWalkAfterRebuildDeleteAndReinsert(t *testing.T) {
	const count = 512
	var source strings.Builder
	source.WriteString("BEGIN {\n")
	source.WriteString("  for (i=1; i<=512; i++) { k=sprintf(\"host-%03d.example\", i); a[k]=1 }\n")
	source.WriteString("  delete a[\"host-003.example\"]; delete a[\"host-211.example\"]; delete a[\"host-489.example\"]; delete a[\"host-510.example\"]\n")
	source.WriteString("  a[\"host-003.example\"]=1; a[\"zz-new.example\"]=1; a[\"example.com ⚠\"]=1\n")
	source.WriteString("  for (k in a) print k\n}\n")

	want := runBusyBoxAWK(t, source.String())
	gotArray := newBusyBoxAWKArray()
	for i := 1; i <= count; i++ {
		gotArray.Insert(fmt.Sprintf("host-%03d.example", i))
	}
	for _, key := range []string{"host-003.example", "host-211.example", "host-489.example", "host-510.example"} {
		gotArray.Delete(key)
	}
	for _, key := range []string{"host-003.example", "zz-new.example", "example.com ⚠"} {
		gotArray.Insert(key)
	}
	got := gotArray.Keys()
	if len(got) != len(want) {
		t.Fatalf("BusyBox hash-walk size Go=%d AWK=%d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("BusyBox hash-walk row %d: Go=%q AWK=%q", i, got[i], want[i])
		}
	}
}

func TestHostGCLRUEqualAgeVictimsFollowBusyBoxAWKOrder(t *testing.T) {
	const hosts = 512
	const currentPoll = uint64(1000)
	const gcVictims = (hosts+19)/20 + 1

	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read original trafficchart-agg: %v", err)
	}
	hostGC, err := extractAWKFunction(string(reference), "host_gc")
	if err != nil {
		t.Fatal(err)
	}
	prelude := fmt.Sprintf(`
function tbl_full_log(s) {}
function host_fold(k) {
  if (!("(other)" in hseen)) { hseen["(other)"]=1; hlast["(other)"]=n; nhost++ }
  delete hseen[k]; delete hlast[k]; nhost--; folded[++nfold]=k
}
BEGIN {
  HOST_MAX=%d; IDLE_LONG_P=10000; IDLE_SHORT_P=10000; IDLE_MIN_P=10000
  n=%d; nhost=%d
  for (i=1; i<=%d; i++) { k=sprintf("host-%%03d.example", i); hseen[k]=1; hlast[k]=0 }
  result=host_gc()
  print nfold
  for (i=1; i<=nfold; i++) print folded[i]
}
`, hosts, currentPoll, hosts, hosts)
	awkRows := runBusyBoxAWK(t, prelude+hostGC)
	if len(awkRows) != gcVictims+1 || awkRows[0] != fmt.Sprint(gcVictims) {
		t.Fatalf("BusyBox host_gc folded %v rows, want %d: %v", awkRows[0], gcVictims, awkRows)
	}
	wantVictims := awkRows[1:]

	newSeeded := func() *Aggregator {
		a := NewAggregator(Config{
			OutputDir: t.TempDir(), Interval: 4 * time.Second, HostMax: hosts,
			TooltipOptionsSet: true, TooltipIdleLong: 0, TooltipIdleShort: 0,
		})
		a.pollSequence = currentPoll
		a.hostIdleLongPolls, a.hostIdleShortPolls, a.hostIdleMinPolls = 10000, 10000, 10000
		for i := 1; i <= hosts; i++ {
			key := fmt.Sprintf("host-%03d.example", i)
			a.hosts[key] = &HostRow{Name: key, Counts: Counts{InBytes: uint64(i)}}
			a.hostLastSeenPoll[key] = 0
			a.hostAWKOrder.Insert(key)
		}
		return a
	}

	// Compare every successive LRU choice, including the mutation caused by
	// inserting (other) on the first fold and deleting each selected key.
	trace := newSeeded()
	for i, want := range wantVictims {
		got := trace.oldestHostVictim()
		if got != want {
			t.Fatalf("LRU victim %d: Go=%q BusyBox awk=%q", i+1, got, want)
		}
		trace.foldHost(got)
	}

	// Also exercise the production collector, not only its selection helper.
	production := newSeeded()
	budget := production.collectHostGarbage()
	if budget != gcVictims-1 { // first fold creates (other), so net frees N-1
		t.Fatalf("host GC net budget=%d, want %d", budget, gcVictims-1)
	}
	if len(production.hosts) != hosts-gcVictims+1 {
		t.Fatalf("host GC remaining host rows=%d, want %d", len(production.hosts), hosts-gcVictims+1)
	}
	for _, victim := range wantVictims {
		if production.hosts[victim] != nil {
			t.Fatalf("production host GC retained BusyBox-selected victim %q", victim)
		}
	}
}

// TestBusyBoxAWKArrayMultipleRebuildsAndClearKeepGrownTable compares the model
// against BusyBox for three table generations (61 -> 251 -> 1021 -> 4093
// buckets) and for split("", a)/delete a, which keep the grown bucket array.
func TestBusyBoxAWKArrayMultipleRebuildsAndClearKeepGrownTable(t *testing.T) {
	const grown = 9000 // crosses the 489, 2009 and 8169 element thresholds
	source := fmt.Sprintf(`BEGIN {
  for (i=1; i<=%d; i++) a["g" i]=1
  for (k in a) printf "G %%s\n", k
  split("", a)
  for (i=1; i<=60; i++) a["k" i]=1
  for (k in a) printf "C %%s\n", k
  delete a
  for (i=1; i<=60; i++) a["m" i]=1
  for (k in a) printf "D %%s\n", k
  for (i=1; i<=60; i++) b["k" i]=1
  for (k in b) printf "F %%s\n", k
}`, grown)
	want := map[string][]string{}
	for _, row := range runBusyBoxAWK(t, source) {
		tag, key, _ := strings.Cut(row, " ")
		want[tag] = append(want[tag], key)
	}

	model := newBusyBoxAWKArray()
	for i := 1; i <= grown; i++ {
		model.Insert(fmt.Sprintf("g%d", i))
	}
	compare := func(tag string, got []string) {
		t.Helper()
		if len(got) != len(want[tag]) {
			t.Fatalf("%s: Go has %d keys, BusyBox %d", tag, len(got), len(want[tag]))
		}
		for i := range got {
			if got[i] != want[tag][i] {
				t.Fatalf("%s row %d: Go=%q BusyBox=%q", tag, i, got[i], want[tag][i])
			}
		}
	}
	compare("G", model.Keys())
	model.Clear()
	for i := 1; i <= 60; i++ {
		model.Insert(fmt.Sprintf("k%d", i))
	}
	compare("C", model.Keys())
	model.Clear()
	for i := 1; i <= 60; i++ {
		model.Insert(fmt.Sprintf("m%d", i))
	}
	compare("D", model.Keys())
	fresh := newBusyBoxAWKArray()
	for i := 1; i <= 60; i++ {
		fresh.Insert(fmt.Sprintf("k%d", i))
	}
	compare("F", fresh.Keys())
}
