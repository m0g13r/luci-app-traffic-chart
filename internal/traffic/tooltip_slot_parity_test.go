package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readAggregatorAWKForTooltipTest(t *testing.T) string {
	t.Helper()
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	data, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped aggregator reference: %v", err)
	}
	return string(data)
}

func runAWKTooltipTest(t *testing.T, source string) []byte {
	t.Helper()
	referenceAWK(t)
	path := filepath.Join(t.TempDir(), "tooltip_reference.awk")
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := referenceAWKCommand(t, "-f", path).CombinedOutput()
	if err != nil {
		t.Fatalf("execute original AWK tooltip path: %v\n%s", err, out)
	}
	return bytes.TrimSpace(out)
}

func TestMatrixGCFreesSlotsInOriginalAWKIndexOrder(t *testing.T) {
	reference := readAggregatorAWKForTooltipTest(t)
	mxGC, err := extractAWKFunction(reference, "mx_gc")
	if err != nil {
		t.Fatal(err)
	}
	awk := `function tbl_full_log(s) {}
BEGIN {
  MX_MAX=40; IDLE_LONG_P=20; IDLE_SHORT_P=5; n=100; mxcnt=4
  mxtn["a"]=3; mxtn["h"]=1
  mxt[1]="a"; mxa[1]="app"; mxb[1]="first"; mxlast[1]=70
  mxt[2]="a"; mxa[2]="app"; mxb[2]="second"; mxlast[2]=75
  mxt[3]="a"; mxa[3]="app"; mxb[3]="active"; mxlast[3]=99
  mxt[4]="h"; mxa[4]="host"; mxb[4]="device"; mxlast[4]=70
  result=mx_gc("a")
  printf "%d %d %d %d %d %d %d\n", result, mxtn["a"], nmxfree, mxfree[1], mxfree[2], (1 in mxt), (2 in mxt)
}`
	awkResult := strings.TrimSpace(string(runAWKTooltipTest(t, awk+mxGC)))
	if want := "1 1 2 1 2 0 0"; awkResult != want {
		t.Fatalf("original mx_gc result=%q, want %q", awkResult, want)
	}

	now := time.Unix(1_700_000_000, 0)
	h := newHistoryAccumulatorWithLimits(now, 40, 500, time.Hour, 10*time.Minute)
	h.currentPoll = 100
	h.idleLongPolls, h.idleShortPolls = 20, 5
	h.relationSize[0] = 3
	h.mxNextSlot = 4
	h.appDest["app"] = map[string]*historyRelated{
		"first":  {Slot: 1, InBytes: 1, LastSeenPoll: 70},
		"second": {Slot: 2, InBytes: 1, LastSeenPoll: 75},
		"active": {Slot: 3, InBytes: 1, LastSeenPoll: 99},
	}
	h.pruneRelations(h.appDest, 0, now)
	if h.relationSize[0] != 1 || h.appDest["app"]["active"] == nil {
		t.Fatalf("Go mx_gc removed wrong entries: size=%d entries=%#v", h.relationSize[0], h.appDest)
	}
	if len(h.mxFreeSlots) != 2 || h.mxFreeSlots[0] != 1 || h.mxFreeSlots[1] != 2 {
		t.Fatalf("Go mx free stack=%v, want AWK append order [1 2]", h.mxFreeSlots)
	}
	if got := h.allocateRelationSlot(2); got != 2 {
		t.Fatalf("Go mx allocator reused slot %d, want last freed slot 2", got)
	}
}

func TestLiveTooltipEqualVolumesKeepAWKMXSlotOrder(t *testing.T) {
	reference := readAggregatorAWKForTooltipTest(t)
	mxTop, err := extractAWKFunction(reference, "mx_top")
	if err != nil {
		t.Fatal(err)
	}
	topJSON, err := extractAWKFunction(reference, "top_json")
	if err != nil {
		t.Fatal(err)
	}
	awk := `function json_text(s) { return s }
function dev_label(s) { return s }
BEGIN {
  mxcnt=3; keepa["HTTPS"]=1
  mxt[1]="a"; mxa[1]="HTTPS"; mxb[1]="z.example"; mxin[1]=10
  mxt[2]="a"; mxa[2]="HTTPS"; mxb[2]="a.example"; mxin[2]=10
  mxt[3]="a"; mxa[3]="HTTPS"; mxb[3]="m.example"; mxin[3]=10
  mx_top(2)
  r=top_json("a","HTTPS",0); print "{" substr(r,2) "}"
}`
	awkOutput := runAWKTooltipTest(t, awk+mxTop+topJSON)
	var awkDoc struct {
		Top [][]any `json:"top"`
	}
	if err := json.Unmarshal(awkOutput, &awkDoc); err != nil {
		t.Fatalf("decode original mx_top output %q: %v", awkOutput, err)
	}

	items := map[string]*historyRelated{
		"z.example": {Slot: 1, Name: "z.example", InBytes: 10},
		"a.example": {Slot: 2, Name: "a.example", InBytes: 10},
		"m.example": {Slot: 3, Name: "m.example", InBytes: 10},
	}
	goRows := liveTooltipRows(items, false)
	goTop := make([][]any, 0, 2)
	for i := 0; i < len(goRows) && i < 2; i++ {
		row := goRows[i].([]any)
		goTop = append(goTop, row)
	}
	got, err := json.Marshal(goTop)
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(awkDoc.Top)
	if err != nil {
		t.Fatal(err)
	}
	if !jsonEqual(got, want) {
		t.Fatalf("Go live tooltip tie order differs from original mx_top():\nGo:  %s\nAWK: %s", got, want)
	}
	if len(awkDoc.Top) != 2 || awkDoc.Top[0][0] != "z.example" || awkDoc.Top[1][0] != "a.example" {
		t.Fatalf("reference fixture no longer exercises AWK slot-order tie: %#v", awkDoc.Top)
	}
}

func TestHistoryRelationEqualScoresKeepAWKSlotOrder(t *testing.T) {
	items := map[string]*historyRelated{
		"z.example": {Slot: 1, Name: "z.example", InBytes: 10},
		"a.example": {Slot: 2, Name: "a.example", InBytes: 10},
		"m.example": {Slot: 3, Name: "m.example", InBytes: 10},
	}
	rows := historyRelatedRows(items, false)
	if len(rows) != 3 {
		t.Fatalf("history related row count=%d, want 3", len(rows))
	}
	for i, want := range []string{"z.example", "a.example", "m.example"} {
		if got := rows[i].([]any)[0]; got != want {
			t.Fatalf("history relation row %d=%q, want AWK slot-order name %q", i, got, want)
		}
	}
}

func TestMXAndPairFreeStacksAreIndependentAndMXTypesShareSlots(t *testing.T) {
	h := newHistoryAccumulator(time.Unix(1_700_000_000, 0))
	if got := h.allocateRelationSlot(0); got != 1 {
		t.Fatalf("first app×host slot=%d, want 1", got)
	}
	if got := h.allocateRelationSlot(1); got != 1 {
		t.Fatalf("first device×app pair slot=%d, want independent slot 1", got)
	}
	if got := h.allocateRelationSlot(2); got != 2 {
		t.Fatalf("first host×device slot=%d, want shared mx slot 2", got)
	}
	h.releaseRelationSlot(0, 1)
	h.releaseRelationSlot(2, 2)
	h.releaseRelationSlot(1, 1)
	if got := h.allocateRelationSlot(2); got != 2 {
		t.Fatalf("mx allocator did not use shared LIFO stack: got %d, want 2", got)
	}
	if got := h.allocateRelationSlot(0); got != 1 {
		t.Fatalf("mx allocator did not reuse remaining shared slot 1: got %d", got)
	}
	if got := h.allocateRelationSlot(1); got != 1 {
		t.Fatalf("pair allocator was affected by mx allocations: got %d, want 1", got)
	}
}

func TestPairGCFreesSlotsInOriginalAWKIndexOrder(t *testing.T) {
	reference := readAggregatorAWKForTooltipTest(t)
	pairGC, err := extractAWKFunction(reference, "pair_gc")
	if err != nil {
		t.Fatal(err)
	}
	awk := `function tbl_full_log(s) {}
BEGIN {
  PAIR_MAX=40; IDLE_LONG_P=20; IDLE_SHORT_P=5; n=100; npair=3; npair_live=3
  pdv[1]="dev"; pap[1]="first"; plast[1]=70
  pdv[2]="dev"; pap[2]="second"; plast[2]=75
  pdv[3]="dev"; pap[3]="active"; plast[3]=99
  pidx["dev" SUBSEP "first"]=1; pidx["dev" SUBSEP "second"]=2; pidx["dev" SUBSEP "active"]=3
  result=pair_gc()
  printf "%d %d %d %d %d %d %d\n", result, npair_live, npfree, pfree[1], pfree[2], (1 in pdv), (2 in pdv)
}`
	awkResult := strings.TrimSpace(string(runAWKTooltipTest(t, awk+pairGC)))
	if want := "1 1 2 1 2 0 0"; awkResult != want {
		t.Fatalf("original pair_gc result=%q, want %q", awkResult, want)
	}

	now := time.Unix(1_700_000_000, 0)
	h := newHistoryAccumulatorWithLimits(now, 1000, 40, time.Hour, 10*time.Minute)
	h.currentPoll = 100
	h.idleLongPolls, h.idleShortPolls = 20, 5
	h.relationSize[1] = 3
	h.pairNextSlot = 3
	h.deviceApps["dev"] = map[string]*historyRelated{
		"first":  {Slot: 1, Name: "first", InBytes: 1, LastSeenPoll: 70},
		"second": {Slot: 2, Name: "second", InBytes: 1, LastSeenPoll: 75},
		"active": {Slot: 3, Name: "active", InBytes: 1, LastSeenPoll: 99},
	}
	h.pruneRelations(h.deviceApps, 1, now)
	if h.relationSize[1] != 1 || h.deviceApps["dev"]["active"] == nil {
		t.Fatalf("Go pair_gc removed wrong entries: size=%d entries=%#v", h.relationSize[1], h.deviceApps)
	}
	if len(h.pairFreeSlots) != 2 || h.pairFreeSlots[0] != 1 || h.pairFreeSlots[1] != 2 {
		t.Fatalf("Go pair free stack=%v, want AWK append order [1 2]", h.pairFreeSlots)
	}
	if got := h.allocateRelationSlot(1); got != 2 {
		t.Fatalf("Go pair allocator reused slot %d, want last freed slot 2", got)
	}
}

func TestHostFoldReleasesSharedMXSlotsInAWKGlobalOrder(t *testing.T) {
	h := newHistoryAccumulator(time.Unix(1_700_000_000, 0))
	h.mxNextSlot = 9
	h.relationSize = [3]int{5, 0, 4}

	// The source relations are deliberately interleaved across both mx types.
	h.hostDevices["victim.example"] = map[string]*historyRelated{
		"device-a": {Slot: 1, Name: "device-a", InBytes: 1},
		"device-b": {Slot: 3, Name: "device-b", InBytes: 2},
	}
	h.hostDevices[otherHostKey] = map[string]*historyRelated{
		"device-a": {Slot: 6, Name: "device-a", InBytes: 10},
		"device-b": {Slot: 8, Name: "device-b", InBytes: 20},
	}
	h.appDest["app-a"] = map[string]*historyRelated{
		"victim.example": {Slot: 2, Name: "victim.example", InBytes: 3},
		otherHostKey:     {Slot: 7, Name: otherHostKey, InBytes: 30},
	}
	h.appDest["app-b"] = map[string]*historyRelated{
		"victim.example": {Slot: 4, Name: "victim.example", InBytes: 4},
		otherHostKey:     {Slot: 9, Name: otherHostKey, InBytes: 40},
	}
	h.appDest["app-c"] = map[string]*historyRelated{
		"victim.example": {Slot: 5, Name: "victim.example", InBytes: 5},
	}

	foldHostAccumulator(h, "victim.example")
	if want := []int{1, 2, 3, 4}; !equalInts(h.mxFreeSlots, want) {
		t.Fatalf("host fold free stack=%v, want AWK global slot order %v", h.mxFreeSlots, want)
	}
	if got := h.allocateRelationSlot(2); got != 4 {
		t.Fatalf("shared mx allocator reused slot %d, want highest freed slot 4", got)
	}
	if got := h.appDest["app-c"][otherHostKey]; got == nil || got.Slot != 5 || got.InBytes != 5 {
		t.Fatalf("noncolliding app×host relation did not retain its AWK slot: %#v", got)
	}
	if got := h.relationSize; got != [3]int{3, 0, 2} {
		t.Fatalf("host fold relation counts=%v, want [3 0 2]", got)
	}
}

func TestDeviceMergeReleasesPairAndMXSlotsInAWKOrder(t *testing.T) {
	h := newHistoryAccumulator(time.Unix(1_700_000_000, 0))
	h.pairNextSlot = 4
	h.mxNextSlot = 4
	h.relationSize = [3]int{0, 4, 4}
	h.deviceApps["old-device"] = map[string]*historyRelated{
		"app-a": {Slot: 2, Name: "app-a", InBytes: 2},
		"app-b": {Slot: 1, Name: "app-b", InBytes: 1},
	}
	h.deviceApps["new-device"] = map[string]*historyRelated{
		"app-a": {Slot: 3, Name: "app-a", InBytes: 20},
		"app-b": {Slot: 4, Name: "app-b", InBytes: 10},
	}
	h.hostDevices["host-a"] = map[string]*historyRelated{
		"old-device": {Slot: 3, Name: "old-device", InBytes: 3},
		"new-device": {Slot: 4, Name: "new-device", InBytes: 30},
	}
	h.hostDevices["host-b"] = map[string]*historyRelated{
		"old-device": {Slot: 1, Name: "old-device", InBytes: 1},
		"new-device": {Slot: 2, Name: "new-device", InBytes: 10},
	}

	mergeDeviceRelations(h, "old-device", "new-device", "Living room")
	if want := []int{1, 2}; !equalInts(h.pairFreeSlots, want) {
		t.Fatalf("device merge pair free stack=%v, want %v", h.pairFreeSlots, want)
	}
	if want := []int{1, 3}; !equalInts(h.mxFreeSlots, want) {
		t.Fatalf("device merge mx free stack=%v, want slot order %v", h.mxFreeSlots, want)
	}
	if got := h.allocateRelationSlot(1); got != 2 {
		t.Fatalf("pair allocator reused %d, want last freed slot 2", got)
	}
	if got := h.allocateRelationSlot(0); got != 3 {
		t.Fatalf("mx allocator reused %d, want last freed slot 3", got)
	}
	if got := h.deviceApps["new-device"]["app-a"].InBytes; got != 22 {
		t.Fatalf("merged pair app-a bytes=%d, want 22", got)
	}
	if got := h.hostDevices["host-b"]["new-device"].InBytes; got != 11 {
		t.Fatalf("merged matrix host-b bytes=%d, want 11", got)
	}
}

func equalInts(got, want []int) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestTooltipOverridesUseAWKNumericCoercion(t *testing.T) {
	t.Setenv("TC_CONF", filepath.Join(t.TempDir(), "missing-config"))
	t.Setenv("OUT_DIR", t.TempDir())
	t.Setenv("LAN_IFACES", "no-such-interface-for-test")
	t.Setenv("LAN_CIDRS", "192.0.2.0/24")
	t.Setenv("DNS_AUTO_RESOLVERS", "0")
	t.Setenv("TOOLTIP_EVERY", "2.5tail")
	t.Setenv("MX_MAX", "40.5tail")
	t.Setenv("PAIR_MAX", "-1.25tail")

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TooltipEvery != 2.5 || cfg.TooltipMatrixMax != 40.5 || cfg.TooltipDeviceAppMax != -1.25 {
		t.Fatalf("tooltip numeric overrides=%#v, want 2.5 / 40.5 / -1.25 AWK coercion", cfg)
	}
}

func TestFractionalAndNegativeTooltipLimitsMatchAWKComparisons(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	h := newHistoryAccumulatorWithLimits(now, 2.5, -1.25, time.Hour, 10*time.Minute)
	for i := 0; i < 4; i++ {
		h.addHistoryRelations(
			formatTestKey("app-%d", i), formatTestKey("device-%d", i), "device",
			formatTestKey("host-%d", i), 1, 0, now,
		)
	}
	// AWK's integer count is compared directly with the fractional limit: two
	// is below 2.5, so a third mx slot is allocated; the next is rejected.
	if h.relationSize[0] != 3 || h.relationSize[2] != 3 {
		t.Fatalf("fractional MX_MAX admitted sizes app=%d host=%d, want 3", h.relationSize[0], h.relationSize[2])
	}
	// A negative PAIR_MAX makes `npair_live >= PAIR_MAX` true immediately;
	// the AWK GC threshold is already false, so no device×app row is admitted.
	if h.relationSize[1] != 0 || len(h.deviceApps) != 0 {
		t.Fatalf("negative PAIR_MAX admitted pair relations: size=%d map=%#v", h.relationSize[1], h.deviceApps)
	}
}

func TestFractionalTooltipEveryUsesAWKIntegerPollBoundary(t *testing.T) {
	a := NewAggregator(Config{
		OutputDir: t.TempDir(), Interval: time.Second,
		Tooltips: true, TooltipEvery: 2.5, TooltipOptionsSet: true,
	})
	if got := a.liveTooltipRefreshPeriod(); got != 3 {
		t.Fatalf("TOOLTIP_EVERY=2.5 refresh period=%d, want first integer poll >=2.5 (3)", got)
	}
}

func TestTooltipTableFullGuardLogMatchesAWKRateLimit(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 4 * time.Second})
	var messages []string
	a.guardLogf = func(message string) { messages = append(messages, message) }
	if a.guardLogEvery != 901 {
		t.Fatalf("TBL_LOG_POLLS=%d, want int(3600/4)+1 = 901", a.guardLogEvery)
	}

	now := time.Unix(1_700_000_000, 0)
	h := a.liveRelations
	h.relationLimits[0] = -1 // AWK MX_MAX<0: GC frees nothing and logs.
	h.currentPoll = 10
	a.pollSequence = 10
	h.pruneRelations(h.appDest, 0, now)
	if len(messages) != 1 || !strings.Contains(messages[0], "application x destination table full") {
		t.Fatalf("first full-table warning=%q, want application×destination guard log", messages)
	}

	// mxgc_at[t] suppresses another collection in the same poll.
	h.pruneRelations(h.appDest, 0, now)
	if len(messages) != 1 {
		t.Fatalf("same-poll retry logged again: %q", messages)
	}

	// tbl_full_log suppresses the same reason until TBL_LOG_POLLS polls pass.
	h.currentPoll = 10 + 900
	a.pollSequence = h.currentPoll
	h.pruneRelations(h.appDest, 0, now.Add(time.Second))
	if len(messages) != 1 {
		t.Fatalf("warning repeated before 901 polls: %q", messages)
	}
	h.currentPoll++
	a.pollSequence = h.currentPoll
	h.pruneRelations(h.appDest, 0, now.Add(2*time.Second))
	if len(messages) != 2 {
		t.Fatalf("warning not repeated at 901 polls: %q", messages)
	}

	// glog_msg() caps all guard messages to 50 for the daemon lifetime.
	for i := 0; i < 60; i++ {
		a.tableFullLog(fmt.Sprintf("synthetic-%d", i))
	}
	if len(messages) != 50 {
		t.Fatalf("guard log count=%d, want process-wide cap 50", len(messages))
	}
}
