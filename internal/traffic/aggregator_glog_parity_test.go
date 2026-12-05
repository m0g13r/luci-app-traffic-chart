package traffic

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFlowCounterAndAdoptionDiagnosticsMatchOriginalGlog(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second, BirthMaxBytes: 100, BirthMaxSet: true,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	base := time.Unix(1_800_000_000, 0)

	rollback := NewAggregator(cfg)
	var rollbackMessages []string
	rollback.guardLogf = func(message string) { rollbackMessages = append(rollbackMessages, message) }
	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	rollback.Poll([]Flow{flow}, base) // warm baseline
	flow.Bytes[0] = 990
	rollback.Poll([]Flow{flow}, base.Add(time.Second))
	wantRollback := fmt.Sprintf("trafficchart: guard: counter went back on a 1790 byte flow: %s (d1=-10 d2=0 q1=0 q2=0)", flow.Key())
	if len(rollbackMessages) != 1 || rollbackMessages[0] != wantRollback {
		t.Fatalf("counter rollback messages=%q, want %q", rollbackMessages, wantRollback)
	}

	adopt := NewAggregator(cfg)
	var adoptMessages []string
	adopt.guardLogf = func(message string) { adoptMessages = append(adoptMessages, message) }
	adopt.warm = false
	adopt.Poll([]Flow{flow}, base)
	wantAdopt := fmt.Sprintf("trafficchart: guard: adopted flow first seen with 1790 bytes: %s", flow.Key())
	if len(adoptMessages) != 1 || adoptMessages[0] != wantAdopt {
		t.Fatalf("adopt messages=%q, want %q", adoptMessages, wantAdopt)
	}
}

func TestShortConntrackRecoveryDiagnosticMatchesOriginalGlog(t *testing.T) {
	cfg := Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	a := NewAggregator(cfg)
	var messages []string
	a.guardLogf = func(message string) { messages = append(messages, message) }
	all := make([]Flow, 60)
	for i := range all {
		all[i] = Flow{
			Protocol: "udp", Src: netip.MustParseAddr("192.168.1.22"), Dst: netip.MustParseAddr("203.0.113.9"),
			SrcPort: uint16(20000 + i), DstPort: 53,
			Bytes: [2]uint64{1000, 800}, Packets: [2]uint64{10, 8},
		}
	}
	base := time.Unix(1_800_000_000, 0)
	a.Poll(all, base)
	if a.active != 60 {
		t.Fatalf("initial active=%d", a.active)
	}
	a.Poll(all[:20], base.Add(time.Second))
	if a.active != 20 || a.shortDropFrom != 60 {
		t.Fatalf("short pass active=%d state=%d/%d", a.active, a.shortDropCount, a.shortDropFrom)
	}
	if len(messages) != 0 {
		t.Fatalf("short conntrack dip logged before recovery: %q", messages)
	}
	a.Poll(all[:48], base.Add(2*time.Second))
	const want = "trafficchart: guard: short conntrack pass: 20 of 60 flows, back to 48 in the next pass"
	if len(messages) != 1 || messages[0] != want {
		t.Fatalf("short conntrack recovery messages=%q, want %q", messages, want)
	}

	// A separate dip that remains below 80% on the very next complete pass
	// is deliberately not logged; the AWK sdrop_from marker is one-pass only.
	b := NewAggregator(cfg)
	var belowMessages []string
	b.guardLogf = func(message string) { belowMessages = append(belowMessages, message) }
	b.Poll(all, base)
	b.Poll(all[:20], base.Add(time.Second))
	b.Poll(all[:47], base.Add(2*time.Second))
	if len(belowMessages) != 0 {
		t.Fatalf("short conntrack dip below 80%% recovery was logged: %q", belowMessages)
	}
}

func TestResolvedDeviceMergeEmitsOriginalGlogDiagnostic(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir()})
	var messages []string
	a.guardLogf = func(message string) { messages = append(messages, message) }
	oldIP := "192.0.2.77"
	mac := "02:11:22:33:44:55"
	addr := netip.MustParseAddr(oldIP)
	a.devices[oldIP] = &DeviceRow{Name: oldIP, IP: oldIP, Counts: Counts{InBytes: 100}}
	a.ipMAC[addrKey(addr)] = mac
	a.macName[mac] = "Test device"
	a.macIPv4[mac] = oldIP
	if got := a.reconcileResolvedDevices(); got != 1 {
		t.Fatalf("merged devices=%d, want 1", got)
	}
	const want = "trafficchart: guard: merged temporarily IP-keyed device 192.0.2.77 into 02:11:22:33:44:55 after address resolution"
	if len(messages) != 1 || messages[0] != want {
		t.Fatalf("device merge messages=%q, want %q", messages, want)
	}
}

func TestResetAndLoadSaturationUseSharedOriginalGlogBudget(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir()})
	var messages []string
	a.guardLogf = func(message string) { messages = append(messages, message) }
	a.Reset(time.Unix(1_800_000_000, 0))
	const resetWant = "trafficchart: guard: history and cumulative totals cleared on request (reset_history)"
	if len(messages) != 1 || messages[0] != resetWant {
		t.Fatalf("reset messages=%q, want %q", messages, resetWant)
	}
	a.LogAggregationSaturation(Load{Interval: 20, WorkMS: 12345, Entries: 987})
	const saturationWant = "trafficchart: guard: aggregation is falling behind: 5 consecutive polls at the interval ceiling (20s) with 12345ms of work per poll (entries=987) - the conntrack table is too big for this CPU"
	if len(messages) != 2 || messages[1] != saturationWant {
		t.Fatalf("saturation messages=%q, want %q", messages, saturationWant)
	}

	// nglog is process-global in the original AWK process and is not reset by
	// hist_reset(). The reset call above therefore consumes one of the same 50
	// slots as later scheduler and Wi-Fi/table diagnostics.
	for i := 0; i < 48; i++ {
		a.glogMessage("budget filler")
	}
	a.LogAggregationSaturation(Load{Interval: 20, WorkMS: 1, Entries: 1})
	if len(messages) != 50 {
		t.Fatalf("shared process glog budget emitted %d messages, want 50", len(messages))
	}
	if messages[49] != "trafficchart: guard: budget filler" {
		t.Fatalf("50th glog message=%q, want final filler", messages[49])
	}
}

func TestPersistenceAvailabilityAndWriteFailureEmitOriginalGlogDiagnostics(t *testing.T) {
	root := t.TempDir()
	out := filepath.Join(root, "out")
	targetDir := filepath.Join(root, "target")
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_PERSIST_ROOTS", root)

	a := NewAggregator(Config{OutputDir: out, Interval: time.Second})
	var messages []string
	a.guardLogf = func(message string) { messages = append(messages, message) }
	target := &historyTargetState{config: HistoryTarget{Dir: targetDir}}
	for tier := range target.savedTime {
		target.savedTime[tier] = make(map[int64]bool)
	}
	a.historyStore = &historyStore{cfg: a.cfg, targets: []*historyTargetState{target}}
	at := time.Unix(1_800_000_000, 0)
	if err := a.attachHistoryTarget(target, at); err != nil {
		t.Fatalf("attach persistence target: %v", err)
	}
	wantAvailable := "trafficchart: guard: persistent history: target " + targetDir + " is available"
	if len(messages) != 1 || messages[0] != wantAvailable {
		t.Fatalf("attach messages=%q, want %q", messages, wantAvailable)
	}

	// A local JSON read failure detaches the target, but the original glog_msg
	// is reserved for a failed sh_t(append|replace) operation. It must not be
	// emitted for failures while preparing the local write.
	target.config.Tiers[0] = true
	target.attached = true
	if err := os.WriteFile(filepath.Join(out, historyFileName(0)), []byte("not-json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.FlushPersistence(at.Add(time.Second), true)
	if len(messages) != 1 {
		t.Fatalf("local JSON read failure emitted persistence-write diagnostic: %q", messages)
	}

	// Now provide a valid local row and fail the actual external append helper.
	// This is the exact branch that calls glog_msg() in persist_flush_one().
	row := `{"t":1800000000,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{"rx":[0,0,0],"tx":[0,0,0]}}`
	if err := os.WriteFile(filepath.Join(out, historyFileName(0)), []byte("["+row+"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(root, "failing-persist-helper")
	script := "#!/bin/sh\n[ \"$1\" = persist ] || exit 91\ncase \"$2\" in append|replace) exit 17;; *) exit 0;; esac\n"
	if err := os.WriteFile(helper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	a.cfg.PersistTimeout = time.Second
	a.historyStore.cfg.PersistTimeout = time.Second
	a.historyStore.persistExecutable = helper
	target.attached = true
	target.state = "ok"
	target.nextTry = time.Time{}
	a.FlushPersistence(at.Add(2*time.Second), true)
	wantFailure := "trafficchart: guard: cannot write history to " + targetDir + " - retrying, the other targets are not affected"
	if len(messages) != 2 || messages[1] != wantFailure {
		t.Fatalf("flush messages=%q, want final %q", messages, wantFailure)
	}
}
