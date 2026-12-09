package traffic

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Counts struct {
	proxyRemainders countRemainders `json:"-"`
	InBytes         uint64          `json:"in_bytes"`
	InPackets       uint64          `json:"in_packets"`
	OutBytes        uint64          `json:"out_bytes"`
	OutPackets      uint64          `json:"out_packets"`
	InBPS           float64         `json:"in_bps"`
	OutBPS          float64         `json:"out_bps"`
	Top             []any           `json:"top,omitempty"`
	Warn            bool            `json:"-"`
}

// countsWire is the JSON shape of Counts. In the shipped aggregator "top" is
// present only for rows that are in keepa/keeph (an empty tooltip list is
// written as "top":[]) and absent for every other row. A nil Top therefore
// means "key absent" and a non-nil empty Top means "top":[]; omitempty alone
// cannot tell the two apart.
type countsWire struct {
	InBytes    uint64  `json:"in_bytes"`
	InPackets  uint64  `json:"in_packets"`
	OutBytes   uint64  `json:"out_bytes"`
	OutPackets uint64  `json:"out_packets"`
	InBPS      float64 `json:"in_bps"`
	OutBPS     float64 `json:"out_bps"`
	Top        *[]any  `json:"top,omitempty"`
}

func topPresence(top []any) *[]any {
	if top == nil {
		return nil
	}
	return &top
}

func (c Counts) wire() countsWire {
	return countsWire{
		InBytes: c.InBytes, InPackets: c.InPackets, OutBytes: c.OutBytes, OutPackets: c.OutPackets,
		InBPS: c.InBPS, OutBPS: c.OutBPS, Top: topPresence(c.Top),
	}
}

func (c Counts) MarshalJSON() ([]byte, error) { return json.Marshal(c.wire()) }

type DeviceRow struct {
	Name  string `json:"name"`
	IP    string `json:"ip"`
	Count int    `json:"count,omitempty"`
	Counts
	ViaIn    uint64 `json:"via_in"`
	ViaOut   uint64 `json:"via_out"`
	Top      []any  `json:"top"`
	Warn     bool   `json:"-"`
	wanRates rateCounters
}

func (d DeviceRow) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Name  string `json:"name"`
		IP    string `json:"ip"`
		Count int    `json:"count,omitempty"`
		countsWire
		ViaIn  uint64 `json:"via_in"`
		ViaOut uint64 `json:"via_out"`
		Top    []any  `json:"top"`
	}{d.Name, d.IP, d.Count, d.Counts.wire(), d.ViaIn, d.ViaOut, d.Top})
}

type HostRow struct {
	Name  string `json:"-"`
	IP    string `json:"-"`
	Count int    `json:"count,omitempty"`
	Counts
	Top  []any `json:"top"`
	Warn bool  `json:"-"`
}

func (h HostRow) MarshalJSON() ([]byte, error) {
	w := h.Counts.wire()
	w.Top = topPresence(h.Top)
	return json.Marshal(struct {
		Count int `json:"count,omitempty"`
		countsWire
	}{h.Count, w})
}

// FlowRow is the compact row consumed by TrafficChart's live-flow table and
// CSV export. DPI details belong to the optional Netify event stream, not this
// high-frequency UI payload.
type FlowRow struct {
	Dev       string  `json:"dev"`
	IP        string  `json:"ip"`
	App       string  `json:"app"`
	Host      string  `json:"host"`
	Dst       string  `json:"dst"`
	DestAlert int     `json:"dest_alert"`
	Port      string  `json:"port"`
	Proto     string  `json:"proto"`
	InBPS     float64 `json:"in_bps"`
	OutBPS    float64 `json:"out_bps"`
	Bytes     uint64  `json:"bytes"`
}

func newTrafficChartFlowRow(f Flow, class trafficClass, app, host string, destAlert bool, inBPS, outBPS float64) FlowRow {
	return FlowRow{
		Dev: class.deviceName, IP: class.deviceIP, App: app, Host: host,
		Dst: class.remote, DestAlert: boolInt(destAlert), Port: liveFlowPortText(f),
		Proto: f.Protocol, InBPS: inBPS, OutBPS: outBPS,
		Bytes: f.Bytes[0] + f.Bytes[1],
	}
}

type Rate struct {
	Win       int     `json:"win"`
	TC        int     `json:"tc"`
	RX        float64 `json:"rx_bps"`
	TX        float64 `json:"tx_bps"`
	CTRX      float64 `json:"ct_rx_bps"`
	CTTX      float64 `json:"ct_tx_bps"`
	UnRX      float64 `json:"un_rx_bps"`
	UnTX      float64 `json:"un_tx_bps"`
	UnRXBytes uint64  `json:"un_rx_bytes"`
	UnTXBytes uint64  `json:"un_tx_bytes"`
	UnRXConf  int     `json:"un_rx_conf"`
	UnTXConf  int     `json:"un_tx_conf"`
	L2        int     `json:"l2"`
	L2Mode    int     `json:"l2_mode"`
	L2N       int     `json:"l2_n"`
	L2Min     int     `json:"l2_min"`
	L2Raw     float64 `json:"l2_raw"`
	HM        int     `json:"hm"`
	HMN       int     `json:"hm_n"`
	TCPK      int     `json:"tcpk"`
	SkipBytes uint64  `json:"skip_bytes"`
	SkipTop   [][]any `json:"skip_top"`
	NoCount   int     `json:"nocount"`
}

type Load struct {
	Entries     int     `json:"entries"`
	WorkMS      float64 `json:"work_ms"`
	Interval    int     `json:"interval"`
	IntervalMax int     `json:"interval_max"`
	Saturated   int     `json:"saturated"`
}

type Persist struct {
	State   string          `json:"state"`
	Sec     int             `json:"sec"`
	Targets []PersistTarget `json:"targets"`
}
type PersistTarget struct {
	Dir     string `json:"dir"`
	State   string `json:"state"`
	Saved   uint64 `json:"saved"`
	Pending int    `json:"pending"`
	Tiers   string `json:"tiers"`
}
type HistoryShaper struct {
	// AWK accumulates drop/ECN/backlog counters as IEEE-754 doubles and only
	// rounds when a history bucket is serialized. Keep float64 here so the
	// stored bucket totals retain the same precision semantics.
	RX [3]float64 `json:"rx"`
	TX [3]float64 `json:"tx"`
}

func (h HistoryShaper) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		RX [3]uint64 `json:"rx"`
		TX [3]uint64 `json:"tx"`
	}{
		RX: [3]uint64{busyBoxPrintfUint64(h.RX[0]), busyBoxPrintfUint64(h.RX[1]), busyBoxPrintfUint64(h.RX[2])},
		TX: [3]uint64{busyBoxPrintfUint64(h.TX[0]), busyBoxPrintfUint64(h.TX[1]), busyBoxPrintfUint64(h.TX[2])},
	})
}

type HistoryBucket struct {
	T   int64            `json:"t"`
	DT  int              `json:"dt"`
	In  uint64           `json:"in"`
	Out uint64           `json:"out"`
	A   map[string][]any `json:"a"`
	D   map[string][]any `json:"d"`
	H   map[string][]any `json:"h"`
	SH  HistoryShaper    `json:"sh"`
}

type historyRelated struct {
	Slot         int // AWK mx/pair table slot; controls GC scan and tie order
	InBytes      uint64
	OutBytes     uint64
	InRemainder  float64
	OutRemainder float64
	Name         string
	Label        string
	Warn         bool
	LastSeen     time.Time
	LastSeenPoll uint64
}

type historyAccumulator struct {
	apps           map[string]*Counts
	devices        map[string]*DeviceRow
	hosts          map[string]*HostRow
	appDest        map[string]map[string]*historyRelated
	deviceApps     map[string]map[string]*historyRelated
	hostDevices    map[string]map[string]*historyRelated
	relationSize   [3]int
	relationLimits [3]float64
	// AWK mx_* tables share one monotonically allocated slot space and LIFO
	// free stack across types "a" and "h". pair_* uses a separate allocator.
	mxNextSlot         int
	mxFreeSlots        []int
	pairNextSlot       int
	pairFreeSlots      []int
	relationPrunedAt   [3]time.Time
	relationPrunedPoll [3]uint64
	relationPrunedSet  [3]bool
	currentPoll        uint64
	idleLong           time.Duration
	idleShort          time.Duration
	idleLongPolls      uint64
	idleShortPolls     uint64
	tableFullLog       func(string)
	in                 uint64
	out                uint64
	started            time.Time
	shaper             HistoryShaper
	shaperBase         HistoryShaper // AWK ssh_* snapshot of global shd_*/she_* totals
}

func newHistoryAccumulator(now time.Time) *historyAccumulator {
	return newHistoryAccumulatorWithLimits(now, historyMatrixTableLimit, historyDeviceAppTableLimit, time.Hour, 10*time.Minute)
}

func newHistoryAccumulatorWithLimits(now time.Time, matrixLimit, deviceAppLimit float64, idleLong, idleShort time.Duration) *historyAccumulator {
	if idleLong < 0 {
		idleLong = 0
	}
	if idleShort < 0 {
		idleShort = 0
	}
	return &historyAccumulator{
		apps: make(map[string]*Counts), devices: make(map[string]*DeviceRow),
		hosts:          make(map[string]*HostRow),
		appDest:        make(map[string]map[string]*historyRelated),
		deviceApps:     make(map[string]map[string]*historyRelated),
		hostDevices:    make(map[string]map[string]*historyRelated),
		relationLimits: [3]float64{matrixLimit, deviceAppLimit, matrixLimit},
		idleLong:       idleLong, idleShort: idleShort,
		started: now,
	}
}

func newHistoryAccumulatorForConfig(now time.Time, cfg Config) *historyAccumulator {
	long, short := cfg.TooltipIdleLong, cfg.TooltipIdleShort
	if cfg.Interval <= 0 {
		cfg.Interval = 4 * time.Second
	}
	h := newHistoryAccumulatorWithLimits(now, cfg.TooltipMatrixMax, cfg.TooltipDeviceAppMax, long, short)
	// trafficchart-agg computes IDLE_LONG_P/IDLE_SHORT_P once at startup and
	// ages tooltip entries by poll number. The +5-poll grace and integer
	// truncation are intentional; adaptive polling does not alter these values.
	pollThreshold := func(window time.Duration) uint64 {
		// IDLE_*_P = int(TBL_IDLE_* / INTERVAL) + 5. Negative
		// thresholds are effectively zero for `age < lim` and therefore
		// make entries eligible immediately, not after the default grace.
		polls := int64(window/cfg.Interval) + 5
		if polls <= 0 {
			return 0
		}
		return uint64(polls)
	}
	if cfg.TooltipIdlePollsSet {
		h.idleLongPolls = cfg.TooltipIdleLongPolls
		h.idleShortPolls = cfg.TooltipIdleShortPolls
	} else {
		h.idleLongPolls = pollThreshold(long)
		h.idleShortPolls = pollThreshold(short)
	}
	return h
}

func (h *historyAccumulator) relationLimit(tableIndex int) float64 {
	if h == nil || tableIndex < 0 || tableIndex >= len(h.relationLimits) {
		return 0
	}
	return h.relationLimits[tableIndex]
}

// allocateRelationSlot mirrors the AWK table allocators. The two matrix
// types (application×destination and destination×device) share one slot space
// and free stack; device×application relations use their own pair allocator.
func (h *historyAccumulator) allocateRelationSlot(tableIndex int) int {
	if h == nil {
		return 0
	}
	if tableIndex == 1 {
		if n := len(h.pairFreeSlots); n > 0 {
			slot := h.pairFreeSlots[n-1]
			h.pairFreeSlots = h.pairFreeSlots[:n-1]
			return slot
		}
		h.pairNextSlot++
		return h.pairNextSlot
	}
	if n := len(h.mxFreeSlots); n > 0 {
		slot := h.mxFreeSlots[n-1]
		h.mxFreeSlots = h.mxFreeSlots[:n-1]
		return slot
	}
	h.mxNextSlot++
	return h.mxNextSlot
}

// releaseRelationSlot preserves AWK's append-to-free-stack order. GC scans
// ascending indices, so the highest slot freed in one pass is reused first.
func (h *historyAccumulator) releaseRelationSlot(tableIndex, slot int) {
	if h == nil || slot <= 0 {
		return
	}
	if tableIndex == 1 {
		h.pairFreeSlots = append(h.pairFreeSlots, slot)
		return
	}
	h.mxFreeSlots = append(h.mxFreeSlots, slot)
}

func (h *historyAccumulator) pruneRelations(table map[string]map[string]*historyRelated, tableIndex int, now time.Time) {
	if h == nil || tableIndex < 0 || tableIndex >= len(h.relationPrunedAt) {
		return
	}
	// The AWK allocator attempts each table's idle GC at most once per poll.
	// Avoid repeatedly scanning a full table for every new relation in the
	// same Conntrack sample. Direct accumulator tests without a poll counter
	// use the supplied timestamp as their poll identity.
	if h.relationPrunedSet[tableIndex] {
		if h.currentPoll > 0 && h.relationPrunedPoll[tableIndex] == h.currentPoll {
			return
		}
		if h.currentPoll == 0 && h.relationPrunedAt[tableIndex].Equal(now) {
			return
		}
	}
	h.relationPrunedSet[tableIndex] = true
	h.relationPrunedAt[tableIndex] = now
	h.relationPrunedPoll[tableIndex] = h.currentPoll
	freed := pruneHistoryRelationsAtPollWithFree(table, &h.relationSize[tableIndex], now, h.relationLimit(tableIndex), h.currentPoll, h.idleLongPolls, h.idleShortPolls, h.idleLong, h.idleShort, func(item *historyRelated) { h.releaseRelationSlot(tableIndex, item.Slot) })
	if freed == 0 && h.tableFullLog != nil {
		what := [...]string{"application x destination", "device x application", "destination x device"}[tableIndex]
		h.tableFullLog(what)
	}
}

type Snapshot struct {
	Since    int64                 `json:"since"`
	Up       float64               `json:"up"`
	Flows    int                   `json:"flows"`
	Rate     Rate                  `json:"rate"`
	Load     Load                  `json:"load"`
	Persist  Persist               `json:"persist"`
	Apps     map[string]*Counts    `json:"apps"`
	Devices  map[string]*DeviceRow `json:"devices"`
	Hosts    map[string]*HostRow   `json:"hosts"`
	TopFlows []FlowRow             `json:"top_flows"`
	TCDiag   string                `json:"tc_diag"`
	Backend  string                `json:"backend"`
	PPEHW    int                   `json:"ppe_hw"`
	Iface    TCFragmentIface       `json:"iface"`
	Shaper   TCFragmentShaper      `json:"shaper"`
	SQM      TCFragmentSQM         `json:"sqm"`
	WAN      []tcWANJSON           `json:"wan"`
	Shapers  []tcPerWANShaper      `json:"shapers"`
}

type TCFragmentIface struct {
	Name     string `json:"name"`
	RXBytes  *int64 `json:"rx_bytes"`
	TXBytes  *int64 `json:"tx_bytes"`
	RXSource string `json:"rx_source"`
	TXSource string `json:"tx_source"`
}
type TCFragmentShaper struct {
	RX map[string]any `json:"rx"`
	TX map[string]any `json:"tx"`
}
type TCFragmentSQM struct {
	// These are sums produced by POSIX-shell arithmetic in tc_resolve().
	// BusyBox ash uses signed 64-bit arithmetic, including wraparound.
	UploadKbit   int64 `json:"upload_kbit"`
	DownloadKbit int64 `json:"download_kbit"`
}

type flowBaseline struct {
	Bytes          [2]uint64
	Packets        [2]uint64
	ConntrackID    uint32
	HasConntrackID bool
	LastSeen       time.Time
	// LastSeenPoll is the trafficchart-agg generation `gen[key]`. GONE_SWEEP
	// requires both a poll-age and an uptime-age threshold before forgetting a
	// flow; wall-clock age alone is not equivalent when polling is adaptive or
	// conntrack reads fail for one or more outer-loop iterations.
	LastSeenPoll uint64
	LastState    string
	RateIn       float64
	RateOut      float64
	// SNIKeys are the pre-NAT original and post-NAT forward client/server tuples.
	// A changed ctnetlink CTA_ID invalidates these tuple-scoped cache entries so a reused
	// tuple cannot inherit the previous connection's hostname.
	SNIKeys [2]string
}

type trafficClass struct {
	deviceKey         string
	deviceName        string
	deviceIP          string
	historyDeviceKey  string // uncapped identity used by daily/year history
	historyDeviceName string
	historyDeviceIP   string
	remote            string // display/host-row form
	port              uint16
	inOriginal        bool
	remoteKey         string // full v6full() key used by DNS map lookup
}

func (c trafficClass) inBytes(orig, reply uint64) uint64 {
	if c.inOriginal {
		return orig
	}
	return reply
}
func (c trafficClass) outBytes(orig, reply uint64) uint64 {
	if c.inOriginal {
		return reply
	}
	return orig
}
func (c trafficClass) inPackets(orig, reply uint64) uint64 {
	if c.inOriginal {
		return orig
	}
	return reply
}
func (c trafficClass) outPackets(orig, reply uint64) uint64 {
	if c.inOriginal {
		return reply
	}
	return orig
}

type Aggregator struct {
	cfg                          Config
	captureMetadata              *CaptureMetadataStore
	pollCaptureSnapshot          *captureMetadataSnapshot
	pollCaptureSnapshotSet       bool
	loadStatus                   Load
	loadStatusSet                bool
	fastEligible                 map[string]aggregateFastEntry
	fastSpare                    map[string]aggregateFastEntry // cleared previous-poll map, reused to avoid a per-poll allocation
	seenBuf                      map[string]bool               // per-poll scratch set, reused between polls
	fastPathSkipped              uint64
	lbl                          *labelEngine
	v6                           *v6Identity
	since                        time.Time
	startedAt                    time.Time
	warm                         bool
	previous                     map[string]flowBaseline
	apps                         map[string]*Counts
	devices                      map[string]*DeviceRow
	hosts                        map[string]*HostRow
	hostLastSeenPoll             map[string]uint64
	hostAWKOrder                 *busyboxAWKArray
	appAWKOrder                  *busyboxAWKArray
	deviceAWKOrder               *busyboxAWKArray
	hostIdleLongPolls            uint64
	hostIdleShortPolls           uint64
	hostIdleMinPolls             uint64
	hostGCLastPoll               uint64
	hostGCBudget                 int
	hostGCSet                    bool
	guardLogAt                   map[string]uint64
	guardLogCount                int
	guardLogEvery                uint64
	guardLogf                    func(string)
	persistConfigLogf            func(string)
	ensureFlashTargetFn          func(string) error
	wifiWarnSet                  bool
	appHoldWindow                time.Duration
	goneGraceWindow              time.Duration
	flows                        []FlowRow
	flowKeys                     []string
	flowIDs                      []string
	flowAWKOrder                 *busyboxAWKArray
	lastPoll                     time.Time
	conntrackGeneration          uint64
	lastCTIn                     uint64
	lastCTOut                    uint64
	conntrackPollValid           bool // false when the current outer poll could not read a complete conntrack snapshot
	ctTotalIn                    uint64
	ctTotalOut                   uint64
	lastCTInPackets              uint64
	lastCTOutPackets             uint64
	active                       int
	lastParsedFlowCount          int // previous successful parse_pass() `nflows`
	shortDropCount               int // `sdrop`: flow count in the suspected short read
	shortDropFrom                int // `sdrop_from`: previous full count, cleared next pass
	skipBytes                    uint64
	skipByIP                     map[string]uint64
	skipIPOrder                  *busyboxAWKArray
	skipBaselines                map[string]skipFlowBaseline
	skipPollSequence             uint64 // not reset by reset_history; mirrors the AWK poll counter
	noCount                      int
	appMap                       map[string]appTupleValue
	nativeApps                   *nativeAppRules
	netifyAppSignatures          *netifyApplicationSignatureStore
	netifyConfigurationMu        sync.RWMutex
	netifyAddressGroupsMu        sync.RWMutex
	netifyAddressGroups          *netifyAddressGroups
	netifyAddressGroupsStateful  *netifyAddressGroups
	netifyAddressGroupsStateless *netifyAddressGroups
	netifyCategoriesMu           sync.RWMutex
	netifyCategories             *netifyCategoryLists
	netifyConfigFingerprintMu    sync.Mutex
	netifyConfigFingerprint      string
	netifyConfigErrMu            sync.RWMutex
	netifyConfigErr              error
	netifyFlowEventMu            sync.RWMutex
	netifyFirstSeen              map[string]time.Time
	netifyLastSeen               map[string]time.Time
	netifyDetectionSignatures    map[string]string
	netifyDigests                map[string]string
	netifyLastEvents             []NetifyFlowEvent
	netifySocket                 *NetifyLocalSocketServer
	appMapRows                   []appMapIndexRow
	appsMapVersion               string
	appMapGeneration             uint64
	netifyIndexGeneration        uint64
	netifyIndexBuilt             bool
	dnsMap                       map[string]dnsResolved
	dnsOldMap                    map[string]dnsResolved
	// dnsLiveScopes mirrors AWK's dlive array. A scope can have current
	// answers but no resolved dnsMap value when those answers are ambiguous;
	// retained dns.old answers must not override that ambiguity.
	dnsLiveScopes           map[string]bool
	dnsMapVersion           string
	dnsOldMapVersion        string
	dnsLookupGeneration     uint64
	dnsMapMACSignature      string
	dnsOldMapMACSignature   string
	sniMap                  map[string]sniMapEntry
	sniMapRows              []sniMapRow
	sniMapVersion           string
	tlsFingerprintMap       map[string]tlsFingerprintMapEntry
	nativeDPIMap            map[string]nativeDPIMapEntry
	nativeDPIMapVersion     string
	nativeGTPMap            map[string]nativeGTPMapEntry
	nativeGTPMapVersion     string
	nativeVLANMap           map[string]nativeVLANMapEntry
	nativeVLANMapVersion    string
	tlsFingerprintVersion   string
	tlsFingerprintRules     *tlsFingerprintRules
	sniMapGeneration        uint64
	sniInvalidations        map[string]int64
	sniInvalidateAll        int64
	sniInvalidateVersion    uint64
	sniInvalidationLoaded   bool
	sniInvalidationsDirty   bool
	sniClientServer         map[string]sniMapEntry
	sniAmbiguous            map[string]bool
	sniIndexBuilt           bool
	sniIndexMapGeneration   uint64
	sniIndexInvalidationVer uint64
	sniIndexNextExpiry      float64
	ipMAC                   map[string]string
	captureMACs             map[string]string
	captureMACModTime       time.Time
	captureMACGeneration    uint64
	macName                 map[string]string
	helperRouterIPs         map[netip.Addr]bool
	macIPv4                 map[string]string
	deviceDisplay           map[string]deviceDisplay
	guaRE                   *regexp.Regexp
	wifiPrev                map[string]WiFiCounter
	wifiActive              map[string]bool
	lastWiFiOrder           []string
	wifiWarnAt              time.Time
	lastHosts               time.Time
	lastGUA                 time.Time
	histApps                map[string]*Counts
	histDevices             map[string]*DeviceRow
	histHosts               map[string]*HostRow
	histIn                  uint64
	histOut                 uint64
	histStarted             time.Time
	histRelations           *historyAccumulator
	liveRelations           *historyAccumulator
	historyClockReady       bool
	historyWall             historyWallClock
	historyLastT            int64
	pollEpochNow            int64
	pollEpochNowSet         bool
	histHour                *historyAccumulator
	histDay                 *historyAccumulator
	historyDaySnapshotAt    time.Time
	hourBucketKey           int64
	dayBucketKey            int64
	historyBucketKeysSet    bool
	tcFragment              TCFragment
	tcHaveSample            bool
	tcTopologyID            string
	tcTopologyKnown         bool
	tcPrevAt                time.Time
	tcPrevRX                *uint64
	tcPrevTX                *uint64
	tcPrevRXPackets         *uint64
	tcPrevTXPackets         *uint64
	tcPrevRXPacketsValid    bool // AWK tcpk_rx_prev: false after a missing packet-counter sample
	tcPrevTXPacketsValid    bool // AWK tcpk_tx_prev: false after a missing packet-counter sample
	tcPrevRXDrop            *uint64
	tcPrevRXECN             *uint64
	tcPrevTXDrop            *uint64
	tcPrevTXECN             *uint64
	tcRateRX                float64
	tcRateTX                float64
	tcTotalRX               float64
	tcTotalTX               float64
	tcRateSamples           []tcRateSample
	tcRateStarted           bool
	tcRateStart             time.Time
	tcRateSequence          uint64
	rateSnapshots           []rateSnapshot
	rateCTRX                float64
	rateCTTX                float64
	rateWinEffective        time.Duration
	rateK                   int // RATE_K, fixed once from startup INTERVAL and RATE_WIN_MAX
	rateSequence            uint64
	ratePollSeconds         float64 // AWK dtp: actual start-to-start outer-loop poll interval
	ratePollStarted         bool
	rateStaleRun            time.Duration
	rateStaleGap            time.Duration
	rateStaleGapAt          time.Time
	rateSyncInitialized     bool // AWK gd_init: first complete sample after any gap only re-baselines
	tcHistory               HistoryShaper
	tcShaperTotals          HistoryShaper // AWK global shd_*/she_* cumulative counters
	tcHistoryShaperBase     HistoryShaper // AWK ssh_* baseline for the active 5m tier
	finalFlush              bool          // set while CloseAllHistory runs: daily-only targets also get l2.cal
	linkAccount             *linkAccounting
	historyStore            *historyStore
	proxyPoll               uint64
	pollSequence            uint64
	// awkPoll mirrors trafficchart-agg's n, which hist_reset() never resets;
	// awkPollOffset = awkPoll - proxyPoll turns a pool poll into AWK's n.
	awkPoll          uint64
	awkPollOffset    uint64
	currentPollStart time.Time // AWK t0 for per-flow identity timestamps during PollWithWiFi
	attrOrder        *attrOrderState
	// proxyDeferDrop postpones the sub-half-byte pool cleanup to the end of
	// attr_match(), as the AWK reference does. proxyPairTrace observes pairs.
	proxyDeferDrop     bool
	proxyPairTrace     func(dir int, app, device string, credit float64)
	tooltipLastPoll    uint64
	tooltipInitialized bool
	proxyRouter        [2]map[string][]*proxySample
	proxyDevices       [2]map[string][]*proxySample
	hostGCKeysBuf      []string
	hostGCMissingBuf   []string
	hostGCCandidates   []hostGCCandidate
	hostGCVictimsBuf   []string
	hostFoldOpsBuf     []hostFoldOp
	topFlowSortBuf     []topFlowSortItem
	topFlowRankBuf     map[string]int
	topFlowScoreBuf    []float64
	rateFoldDeferred   bool // collectHostGarbage batches rateSnapshots folds
	hostRates          map[string]*hostRateHist
	hostRateR          int
	hostRateFree       []*hostRateHist
	hostRateSeq        uint64
	rateFoldVictims    []string // victims waiting for that batch
	topFlowCandBuf     []int32
	topFlowPairBuf     []topFlowRankPair
}

func NewAggregator(cfg Config) *Aggregator {
	if cfg.NetifyAddressGroupsDir == "" {
		cfg.NetifyAddressGroupsDir = "/etc/trafficchart/netify/address-groups.d"
	}
	if cfg.NetifyCategoriesDir == "" {
		cfg.NetifyCategoriesDir = "/etc/trafficchart/netify/categories.d"
	}
	if cfg.NetifyCustomCategoriesFile == "" {
		cfg.NetifyCustomCategoriesFile = "/etc/trafficchart/netify/custom-categories.json"
	}
	if cfg.NetifyCategoryIndexFile == "" {
		cfg.NetifyCategoryIndexFile = "/etc/trafficchart/netify/netify-categories.json"
	}
	// Config literals are also used by library callers and tests. Match the
	// OpenWrt default unless LoadConfig explicitly supplied app_max=0.
	if !cfg.AppMaxSet && cfg.AppMax == 0 {
		cfg.AppMax = 400
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 4 * time.Second
	}
	if cfg.IntervalMax <= 0 {
		cfg.IntervalMax = 20 * time.Second
	}
	if cfg.IntervalMax < cfg.Interval {
		cfg.IntervalMax = cfg.Interval
	}
	if awkLess(cfg.HistoryHourSeconds, 1) {
		cfg.HistoryHourSeconds = 3600
	}
	if awkLess(cfg.HistoryDaySeconds, 1) {
		cfg.HistoryDaySeconds = 86400
	}
	if cfg.RateWin <= 0 {
		cfg.RateWin = 20 * time.Second
	}
	if cfg.RateWin < 2*cfg.Interval {
		cfg.RateWin = 2 * cfg.Interval
	}
	if cfg.AttrPolls <= 0 {
		// Direct library callers may omit AttrWindow; preserve the legacy
		// 60-second default. LoadConfig supplies AttrPolls explicitly, which
		// also preserves an explicitly configured ATTR_WIN=0.
		window := cfg.AttrWindow
		if window <= 0 {
			window = 60 * time.Second
		}
		cfg.AttrPolls = int(window/cfg.Interval) + 1
		if cfg.AttrPolls < 2 {
			cfg.AttrPolls = 2
		}
	}
	if !cfg.AttrMinBytesSet && cfg.AttrMinBytes == 0 {
		// Config literals that omit the field retain the shell default. The
		// LoadConfig path marks it present so an explicit ATTR_MIN=0 survives.
		cfg.AttrMinBytes = 262144
	}
	if cfg.HostMax <= 0 {
		cfg.HostMax = 512
	}
	if cfg.HostMax < 20 {
		cfg.HostMax = 20
	}
	if !cfg.AppHoldSet {
		cfg.AppHoldIntervals = 3
	}
	if !cfg.BirthMaxSet {
		cfg.BirthMaxBytes = 1073741824
	}
	if !cfg.GoneGraceSet {
		cfg.GoneGraceIntervals = 5
	}
	appHoldIntervals := cfg.AppHoldIntervals - 1
	if awkLess(appHoldIntervals, 0) {
		appHoldIntervals = 0
	}
	appHoldWindow := intervalMultipleDuration(cfg.Interval, appHoldIntervals)
	goneGraceWindow := intervalMultipleDuration(cfg.Interval, cfg.GoneGraceIntervals)
	if !cfg.TooltipOptionsSet {
		if cfg.TooltipEvery == 0 {
			cfg.TooltipEvery = 2.0
		}
		if cfg.TooltipMatrixMax == 0 {
			cfg.TooltipMatrixMax = float64(historyMatrixTableLimit)
		}
		if cfg.TooltipDeviceAppMax == 0 {
			cfg.TooltipDeviceAppMax = float64(historyDeviceAppTableLimit)
		}
		if cfg.TooltipIdleLong <= 0 {
			cfg.TooltipIdleLong = time.Hour
		}
		if cfg.TooltipIdleShort <= 0 {
			cfg.TooltipIdleShort = 10 * time.Minute
		}
	}
	// The shell aggregator computes these thresholds once from the startup
	// INTERVAL and then compares poll numbers, even while adaptive polling
	// changes the real elapsed time between polls.
	pollThreshold := func(window time.Duration, grace int64) uint64 {
		// AWK evaluates int(window / INTERVAL) + grace. Integer division in
		// Go durations truncates toward zero as AWK int() does. A negative
		// result is equivalent to zero for the later `age < lim` test: every
		// nonnegative age already meets that idle threshold.
		polls := int64(window/cfg.Interval) + grace
		if polls <= 0 {
			return 0
		}
		return uint64(polls)
	}
	hostIdleLongPolls := pollThreshold(cfg.TooltipIdleLong, 5)
	hostIdleShortPolls := pollThreshold(cfg.TooltipIdleShort, 5)
	// IDLE_MIN_P = int(TBL_IDLE_SHORT / 5 / INTERVAL) + 2.
	// Keep the division order and truncation of the AWK expression.
	minPolls := int64((cfg.TooltipIdleShort/5)/cfg.Interval) + 2
	if minPolls < 0 {
		minPolls = 0
	}
	hostIdleMinPolls := uint64(minPolls)
	if cfg.TooltipIdlePollsSet {
		hostIdleLongPolls = cfg.TooltipIdleLongPolls
		hostIdleShortPolls = cfg.TooltipIdleShortPolls
		hostIdleMinPolls = cfg.TooltipIdleMinPolls
	}
	guardLogEvery := uint64(time.Hour/cfg.Interval) + 1 // TBL_LOG_POLLS = int(3600 / INTERVAL) + 1
	now := time.Now()
	a := &Aggregator{
		cfg: cfg, since: now, startedAt: now, warm: true,
		loadStatus:        Load{IntervalMax: int(cfg.IntervalMax.Seconds())},
		rateWinEffective:  cfg.RateWin,
		rateK:             rateRingSize(cfg.RateWin, cfg.Interval),
		ratePollSeconds:   cfg.Interval.Seconds(),
		previous:          make(map[string]flowBaseline),
		skipByIP:          make(map[string]uint64),
		skipIPOrder:       newBusyBoxAWKArray(),
		skipBaselines:     make(map[string]skipFlowBaseline),
		apps:              make(map[string]*Counts),
		devices:           make(map[string]*DeviceRow),
		hosts:             make(map[string]*HostRow),
		hostLastSeenPoll:  make(map[string]uint64),
		hostAWKOrder:      newBusyBoxAWKArray(),
		appAWKOrder:       newBusyBoxAWKArray(),
		deviceAWKOrder:    newBusyBoxAWKArray(),
		hostIdleLongPolls: hostIdleLongPolls, hostIdleShortPolls: hostIdleShortPolls, hostIdleMinPolls: hostIdleMinPolls,
		guardLogAt: make(map[string]uint64), guardLogEvery: guardLogEvery,
		appHoldWindow: appHoldWindow, goneGraceWindow: goneGraceWindow,
		lastPoll:            now,
		conntrackPollValid:  true,
		appMap:              make(map[string]appTupleValue),
		nativeApps:          &nativeAppRules{},
		netifyAppSignatures: &netifyApplicationSignatureStore{},
		dnsMap:              make(map[string]dnsResolved),
		dnsOldMap:           make(map[string]dnsResolved),
		dnsLiveScopes:       make(map[string]bool),
		sniMap:              make(map[string]sniMapEntry),
		tlsFingerprintMap:   make(map[string]tlsFingerprintMapEntry),
		nativeDPIMap:        make(map[string]nativeDPIMapEntry),
		nativeGTPMap:        make(map[string]nativeGTPMapEntry),
		nativeVLANMap:       make(map[string]nativeVLANMapEntry),
		tlsFingerprintRules: &tlsFingerprintRules{},
		sniClientServer:     make(map[string]sniMapEntry),
		sniAmbiguous:        make(map[string]bool),
		sniInvalidations:    make(map[string]int64),
		ipMAC:               make(map[string]string),
		macName:             make(map[string]string),
		helperRouterIPs:     make(map[netip.Addr]bool),
		macIPv4:             make(map[string]string),
		deviceDisplay:       make(map[string]deviceDisplay),
		wifiPrev:            make(map[string]WiFiCounter),
		wifiActive:          make(map[string]bool),
		histApps:            make(map[string]*Counts),
		histDevices:         make(map[string]*DeviceRow),
		histHosts:           make(map[string]*HostRow),
		histStarted:         now, histRelations: newHistoryAccumulatorForConfig(now, cfg), liveRelations: newHistoryAccumulatorForConfig(now, cfg), historyClockReady: now.Unix() >= 1700000000,
		histHour:     newHistoryAccumulatorForConfig(now, cfg),
		histDay:      newHistoryAccumulatorForConfig(now, cfg),
		linkAccount:  newLinkAccounting(cfg.L2Overhead, cfg),
		proxyRouter:  [2]map[string][]*proxySample{make(map[string][]*proxySample), make(map[string][]*proxySample)},
		proxyDevices: [2]map[string][]*proxySample{make(map[string][]*proxySample), make(map[string][]*proxySample)},
		fastEligible: make(map[string]aggregateFastEntry),
	}
	if cfg.IntervalMaxDisplaySet {
		a.loadStatus.IntervalMax = cfg.IntervalMaxDisplay
	}
	for _, acc := range []*historyAccumulator{a.liveRelations, a.histRelations, a.histHour, a.histDay} {
		if acc != nil {
			acc.tableFullLog = a.tableFullLog
		}
	}
	a.linkAccount.loadCalibration(filepath.Join(cfg.OutputDir, "l2.cal"))
	if err := a.ReloadNetifyConfiguration(); err != nil {
		a.setNetifyConfigLoadError(err)
	}
	if fingerprint, err := netifyConfigurationFingerprint(cfg.NetifyAddressGroupsDir, cfg.NetifyCategoriesDir, cfg.NetifyCustomCategoriesFile, cfg.NetifyCategoryIndexFile); err == nil {
		a.netifyConfigFingerprint = fingerprint
	}
	return a
}

func (a *Aggregator) Poll(flows []Flow, now time.Time) {
	a.PollWithWiFi(flows, nil, false, now)
}

func (a *Aggregator) setPollEpochNow(epochNow int64) func() {
	previous, wasSet := a.pollEpochNow, a.pollEpochNowSet
	a.pollEpochNow, a.pollEpochNowSet = epochNow, true
	return func() {
		a.pollEpochNow, a.pollEpochNowSet = previous, wasSet
	}
}

func (a *Aggregator) effectiveEpochNow(fallback time.Time) int64 {
	if a.pollEpochNowSet {
		return a.pollEpochNow
	}
	return fallback.Unix()
}

// PollIncomplete mirrors the outer trafficchart-agg loop when parse_pass()
// cannot read the conntrack source: the flow table/baselines are left intact,
// but maps, Wi-Fi counters, rate history and the later TC/snapshot stages still
// advance. A successfully completed empty dump is different: it runs the
// ordinary zero-flow pass and lets the reference GONE_GRACE logic age flows.
func (a *Aggregator) PollIncomplete(wifi map[string]WiFiCounter, wifiOK bool, now time.Time, wifiOrder ...[]string) {
	a.PollIncompleteAtEpoch(wifi, wifiOK, now, now.Unix(), wifiOrder...)
}

// PollIncompleteAtEpoch advances the outer-loop map readers with the cached
// epoch_now value calculated at poll start. A zero epoch means wall time is
// not currently trusted, matching trafficchart-agg's expiry-disable behavior.
func (a *Aggregator) PollIncompleteAtEpoch(wifi map[string]WiFiCounter, wifiOK bool, now time.Time, epochNow int64, wifiOrder ...[]string) {
	restoreEpoch := a.setPollEpochNow(epochNow)
	defer restoreEpoch()
	restoreCaptureSnapshot := a.beginCaptureMetadataPoll()
	defer restoreCaptureSnapshot()
	// parse_pass() returned with r<0 before rates_update() recomputes the
	// aggregate conntrack totals. Those cumulative totals therefore have no
	// change this poll; clear the per-poll deltas instead of reusing the prior
	// successful poll's values. Carry the failed-read state through the later
	// TC stage so link accounting does not mistake TC-only observations for
	// traffic absent from conntrack.
	a.conntrackPollValid = false
	a.lastCTIn, a.lastCTOut = 0, 0
	a.lastCTInPackets, a.lastCTOutPackets = 0, 0
	a.pollSequence++
	a.awkPoll++
	a.beginAttrPoll()
	a.skipPollSequence++
	for _, h := range []*historyAccumulator{a.liveRelations, a.histRelations, a.histHour, a.histDay} {
		if h != nil {
			h.currentPoll = a.pollSequence
		}
	}
	// The shell updates dtp at the top of every outer loop, including a failed
	// conntrack read. Keep its unbounded start-to-start interval separately from
	// the capped elapsed value used by some counter-aging paths.
	if !a.ratePollStarted {
		a.ratePollStarted = true // the first AWK outer poll keeps dtp=INTERVAL
	} else if elapsed := now.Sub(a.lastPoll).Seconds(); elapsed > 0 {
		a.ratePollSeconds = elapsed
	}
	a.lastPoll = now
	a.loadAppsMap()
	a.loadDNSMapsAtEpoch(epochNow)
	a.loadSNIMapAtEpoch(epochNow)
	a.loadTLSFingerprintMapAtEpoch(epochNow)
	a.loadNativeDPIMapAtEpoch(epochNow)
	a.loadNativeGTPMapAtEpoch(epochNow)
	a.loadNativeVLANMapAtEpoch(epochNow)
	a.loadCaptureMACMap()
	a.rebuildNetifyIndex()
	a.loadSNIGlobalAtEpoch(epochNow)
	a.loadRDNSAtEpoch(epochNow)
	for _, row := range a.apps {
		row.InBPS, row.OutBPS = 0, 0
	}
	for _, row := range a.devices {
		row.InBPS, row.OutBPS = 0, 0
	}
	for _, row := range a.hosts {
		row.InBPS, row.OutBPS = 0, 0
	}
	if wifiOK {
		a.applyWiFiSample(wifi, wifiOrder...)
	}
	// parse_pass() returned before router_attribute()/fast_sweep(), so the
	// conntrack baselines and proxy queues remain untouched on this cycle.
	a.proxyPoll++
	a.awkPollOffset = a.awkPoll - a.proxyPoll
	a.updateEntityRates(now)
}

// SetLoadStatus publishes the completed previous polling cycle in the next
// classes.json snapshot, matching the legacy emit-before-scheduler ordering.
// SetCaptureMetadataStore connects the in-process capture producer to the
// aggregator. The shared store is optional so standalone/legacy readers keep
// their file-based compatibility path.
func (a *Aggregator) SetCaptureMetadataStore(store *CaptureMetadataStore) {
	if a != nil {
		a.captureMetadata = store
	}
}

// beginCaptureMetadataPoll pins one immutable capture generation for the
// complete aggregator poll. Without this, capture could publish between the
// DNS, SNI, DPI and VLAN loader calls and produce a mixed-generation view.
func (a *Aggregator) beginCaptureMetadataPoll() func() {
	if a == nil {
		return func() {}
	}
	previousSnapshot, previousSet := a.pollCaptureSnapshot, a.pollCaptureSnapshotSet
	if a.captureMetadata != nil {
		a.pollCaptureSnapshot = a.captureMetadata.current()
	} else {
		a.pollCaptureSnapshot = nil
	}
	a.pollCaptureSnapshotSet = true
	return func() {
		a.pollCaptureSnapshot, a.pollCaptureSnapshotSet = previousSnapshot, previousSet
	}
}

func (a *Aggregator) captureMetadataForPoll() *captureMetadataSnapshot {
	if a == nil {
		return nil
	}
	if a.pollCaptureSnapshotSet {
		return a.pollCaptureSnapshot
	}
	if a.captureMetadata != nil {
		return a.captureMetadata.current()
	}
	return nil
}

func (a *Aggregator) SetLoadStatus(status Load) {
	status.Entries = a.active
	if a.cfg.IntervalMaxDisplaySet {
		status.IntervalMax = a.cfg.IntervalMaxDisplay
	}
	a.loadStatus = status
	a.loadStatusSet = true
}

// LoadStatus returns the values that will be published in the next snapshot.
func (a *Aggregator) LoadStatus() Load {
	status := a.loadStatus
	status.Entries = a.active
	return status
}

// PollWithWiFi applies one complete ctnetlink snapshot and, when wifiOK is
// true, a fresh nl80211 station-counter sample. Conntrack dumps are accepted
// only after NLMSG_DONE; no partial table reaches the aggregator. CTA_ID is
// used to detect tuple reuse; no asynchronous event stream can race a later
// incarnation of the same tuple.
func (a *Aggregator) PollWithWiFi(flows []Flow, wifi map[string]WiFiCounter, wifiOK bool, now time.Time, wifiOrder ...[]string) {
	a.PollWithWiFiAtEpoch(flows, wifi, wifiOK, now, now.Unix(), wifiOrder...)
}

// PollWithWiFiAtEpoch is the epoch_now-aware outer-loop entry point. It keeps
// map loading and per-flow expiry lookups on the same cached wall clock sample.
func (a *Aggregator) PollWithWiFiAtEpoch(flows []Flow, wifi map[string]WiFiCounter, wifiOK bool, now time.Time, epochNow int64, wifiOrder ...[]string) {
	a.pollWithWiFiAtEpoch(flows, wifi, wifiOK, now, epochNow, false, wifiOrder...)
}

// PollWithWiFiAtEpochOwned processes a caller-owned flow slice in place. The
// caller transfers ownership for the duration of this synchronous call and
// must not inspect or retain the slice until the call returns. This avoids an
// additional full []Flow copy in the daemon's reusable conntrack-buffer path.
func (a *Aggregator) PollWithWiFiAtEpochOwned(flows []Flow, wifi map[string]WiFiCounter, wifiOK bool, now time.Time, epochNow int64, wifiOrder ...[]string) {
	a.pollWithWiFiAtEpoch(flows, wifi, wifiOK, now, epochNow, true, wifiOrder...)
}

func (a *Aggregator) pollWithWiFiAtEpoch(flows []Flow, wifi map[string]WiFiCounter, wifiOK bool, now time.Time, epochNow int64, ownsFlows bool, wifiOrder ...[]string) {
	a.conntrackPollValid = true
	restoreEpoch := a.setPollEpochNow(epochNow)
	defer restoreEpoch()
	restoreCaptureSnapshot := a.beginCaptureMetadataPoll()
	defer restoreCaptureSnapshot()
	a.currentPollStart = now
	defer func() { a.currentPollStart = time.Time{} }()
	a.pollSequence++
	a.awkPoll++
	a.beginAttrPoll()
	a.skipPollSequence++
	for _, h := range []*historyAccumulator{a.liveRelations, a.histRelations, a.histHour, a.histDay} {
		if h != nil {
			h.currentPoll = a.pollSequence
		}
	}
	if !a.ratePollStarted {
		a.ratePollStarted = true // t0prev<0 on the shell's first outer poll
	} else if pollElapsed := now.Sub(a.lastPoll).Seconds(); pollElapsed > 0 {
		a.ratePollSeconds = pollElapsed
	}
	elapsed := now.Sub(a.lastPoll).Seconds()
	if elapsed <= 0 || elapsed > 60 {
		elapsed = a.cfg.Interval.Seconds()
	}
	a.lastPoll = now
	// The dump reader only returns after NLMSG_DONE and rejects interrupted,
	// truncated or overrun snapshots. An empty but complete dump is an ordinary
	// zero-flow poll: the AWK reference keeps old flow baselines through its
	// normal GONE_GRACE cleanup and does not reset link/conntrack generations.
	a.loadAppsMap()
	a.loadDNSMapsAtEpoch(epochNow)
	a.loadSNIMapAtEpoch(epochNow)
	a.loadTLSFingerprintMapAtEpoch(epochNow)
	a.loadNativeDPIMapAtEpoch(epochNow)
	a.loadNativeGTPMapAtEpoch(epochNow)
	a.loadNativeVLANMapAtEpoch(epochNow)
	a.loadCaptureMACMap()
	a.rebuildNetifyIndex()
	a.loadSNIGlobalAtEpoch(epochNow)
	a.loadRDNSAtEpoch(epochNow)
	for _, v := range a.apps {
		v.InBPS, v.OutBPS = 0, 0
	}
	for _, v := range a.devices {
		v.InBPS, v.OutBPS = 0, 0
	}
	for _, v := range a.hosts {
		v.InBPS, v.OutBPS = 0, 0
	}
	if wifiOK {
		a.applyWiFiSample(wifi, wifiOrder...)
	}

	a.proxyPoll++
	a.awkPollOffset = a.awkPoll - a.proxyPoll
	// Join packet-capture VLAN metadata before building the flow hash. Netify
	// includes vlan_id in ndFlow::Hash(); conntrack itself does not expose the
	// 802.1Q tag. Work on a private copy and clear capture-derived fields first
	// so a reused input slice cannot carry stale VLAN metadata across polls.
	if len(flows) != 0 && !ownsFlows {
		flows = append([]Flow(nil), flows...)
	}
	for i := range flows {
		flows[i].VLANID, flows[i].HasVLANID = 0, false
		if vlanID, ok := a.lookupFlowNativeVLANID(flows[i], epochNow); ok {
			flows[i].VLANID, flows[i].HasVLANID = vlanID, true
		}
	}
	seen := a.takeSeenMap(len(flows))
	defer a.putSeenMap(seen)
	a.flows = a.flows[:0]
	a.flowKeys = a.flowKeys[:0]
	a.flowIDs = a.flowIDs[:0]
	a.active = 0
	var ctIn, ctOut, ctInPackets, ctOutPackets uint64
	a.noCount = 0
	var nextFastEligible map[string]aggregateFastEntry
	if a.cfg.FastPath {
		nextFastEligible = a.takeFastMap(len(a.fastEligible))
	}
	collectNetifyEvents := a.netifyEventsActive()
	var netifyEvents []NetifyFlowEvent
	var netifyPurges []NetifyFlowPurgeEvent
	if collectNetifyEvents {
		netifyEvents = make([]NetifyFlowEvent, 0, len(flows))
		// These maps are also read by local-socket status/flow requests before
		// the first conntrack poll has completed. Publish their lazy creation
		// under the same mutex used by every reader and subsequent writer.
		a.netifyFlowEventMu.Lock()
		if a.netifyFirstSeen == nil {
			a.netifyFirstSeen = make(map[string]time.Time)
		}
		if a.netifyLastSeen == nil {
			a.netifyLastSeen = make(map[string]time.Time)
		}
		if a.netifyDetectionSignatures == nil {
			a.netifyDetectionSignatures = make(map[string]string)
		}
		if a.netifyDigests == nil {
			a.netifyDigests = make(map[string]string)
		}
		a.netifyFlowEventMu.Unlock()
	}
	for _, f := range flows {
		// Counter baselines and in-process flow state are keyed only by the
		// conntrack tuple/zone. Flow.Key retains the optional VLAN suffix solely
		// for the external Netify digest contract.
		key := f.accountingKey()
		netifyKey := f.Key()
		priorFast, hadPriorFast := a.fastEligible[key]
		// The AWK parser also rejects a non-host reply source for WAN-originated
		// rows. It checks this only when the original source is not LAN-local;
		// transparent LAN->router flows intentionally do not use this guard.
		nonHostRow := isNonHost(f.Src) || isNonHost(f.Dst)
		if !a.isLAN(f.Src) && f.ReplySrc.IsValid() && isNonHost(f.ReplySrc) {
			nonHostRow = true
		}
		// Invalid/non-host rows and unclassified public-to-public rows use the
		// same I/S fast-cache classes as the original parse_pass().
		if nonHostRow {
			if a.cfg.FastPath {
				if f.snapshotUnchanged && hadPriorFast && priorFast.kind == aggregateFastIgnore {
					a.fastPathSkipped++
				}
				stageAggregateFastEntry(nextFastEligible, key, aggregateFastEntry{kind: aggregateFastIgnore})
			}
			continue
		}
		if a.cfg.FastPath && !collectNetifyEvents && f.snapshotUnchanged && hadPriorFast {
			switch priorFast.kind {
			case aggregateFastIgnore:
				stageAggregateFastEntry(nextFastEligible, key, priorFast)
				a.fastPathSkipped++
				continue
			case aggregateFastSkipPublic:
				if priorFast.skipKey != "" {
					if baseline, exists := a.skipBaselines[priorFast.skipKey]; exists {
						baseline.lastSeen = a.skipPollSequence
						a.skipBaselines[priorFast.skipKey] = baseline
						stageAggregateFastEntry(nextFastEligible, key, priorFast)
						a.fastPathSkipped++
						continue
					}
				}
			case aggregateFastCounted:
				if priorFast.zeroCount == (f.Protocol == "tcp" && f.State == "ESTABLISHED" &&
					f.Bytes[0] == 0 && f.Bytes[1] == 0 && f.Packets[0] == 0 && f.Packets[1] == 0) &&
					a.aggregateFastCanSkip(key) {
					var class trafficClass
					if priorFast.class != nil {
						class = *priorFast.class
					}
					a.updateDeviceDisplay(class.deviceKey, class.deviceName, class.deviceIP)
					a.active++
					seen[key] = true
					if priorFast.zeroCount {
						a.noCount++
					}
					old := a.previous[key]
					old.LastSeen = now
					old.LastSeenPoll = a.awkPoll
					old.LastState = f.State
					if !priorFast.proxy {
						old.RateIn *= 0.5
						old.RateOut *= 0.5
						rin, rout := old.RateIn, old.RateOut
						app, appHost, destAlert := a.flowDisplay(key, f)
						a.decayTopFlowFact(key, rin+rout)
						// top_flows uses app_disp(), not app_name(): APP_MAX must not
						// be consumed by a display-only stable-flow refresh.
						if rin+rout >= 32 {
							a.flows = append(a.flows, newTrafficChartFlowRow(f, class, app, appHost, destAlert, rin, rout))
							a.flowKeys = append(a.flowKeys, class.deviceKey)
							a.flowIDs = append(a.flowIDs, key)
						}
					}
					a.previous[key] = old
					stageAggregateFastEntry(nextFastEligible, key, priorFast)
					a.fastPathSkipped++
					continue
				}
			}
		}
		// vflow detection must precede ordinary classification. A transparent
		// REDIRECT flow also looks like LAN -> WAN to classify(), but the AWK
		// parser diverts eligible listeners before calling dev_key().
		proxyClass, isProxyService, attrEligible := a.classifyProxyService(f)
		var class trafficClass
		ok := isProxyService
		if isProxyService {
			class = proxyClass
		} else {
			class, ok = a.classify(f)
		}
		if !ok && !isProxyService {
			a.trackUnclassifiedPublicFlow(f)
			if a.cfg.FastPath {
				entry := aggregateFastEntry{kind: aggregateFastIgnore}
				if f.Src.IsValid() && f.Dst.IsValid() && !a.isLAN(f.Src) && !a.isLAN(f.Dst) {
					entry = aggregateFastEntry{kind: aggregateFastSkipPublic, skipKey: skipFlowKey(f)}
				}
				stageAggregateFastEntry(nextFastEligible, key, entry)
			}
			continue
		}
		isZeroCount := f.Protocol == "tcp" && f.State == "ESTABLISHED" &&
			f.Bytes[0] == 0 && f.Bytes[1] == 0 && f.Packets[0] == 0 && f.Packets[1] == 0
		if isZeroCount {
			a.noCount++
		}
		if !isProxyService {
			a.updateDeviceDisplay(class.deviceKey, class.deviceName, class.deviceIP)
		}
		a.active++
		seen[key] = true
		old, exists := a.previous[key]
		// The shell reference does not receive CTA_ID. Keep the tuple baseline
		// and let its counter-decrease / TCP-state rules decide whether this is
		// a new connection. A changed kernel ID alone must not manufacture a
		// reset: when counters continue increasing, AWK counts only the delta.
		d1, d2 := delta(f.Bytes[0], old.Bytes[0]), delta(f.Bytes[1], old.Bytes[1])
		q1, q2 := delta(f.Packets[0], old.Packets[0]), delta(f.Packets[1], old.Packets[1])
		if a.warm && !exists {
			d1, d2, q1, q2 = 0, 0, 0, 0
		}
		forcedReset := exists && old.LastState != "" && isClosingState(old.LastState) && !isClosingState(f.State)
		counterWentBack := exists && (f.Bytes[0] < old.Bytes[0] || f.Bytes[1] < old.Bytes[1] ||
			f.Packets[0] < old.Packets[0] || f.Packets[1] < old.Packets[1])
		resetToCurrent := false
		if exists && (counterWentBack || forcedReset) {
			// Match parse_pass(): a state transition out of a closing TCP state
			// always starts a new connection, even if the new counters are huge.
			// A counter rollback does so only for a flow no larger than
			// BIRTH_MAX. For a long-lived flow, clamp only the counters that went
			// backwards; positive deltas in the other direction still count.
			if forcedReset || awkLessEqual(float64(f.Bytes[0])+float64(f.Bytes[1]), a.cfg.BirthMaxBytes) {
				d1, d2 = f.Bytes[0], f.Bytes[1]
				q1, q2 = f.Packets[0], f.Packets[1]
				a.invalidateConntrackFlowAt(key, now)
				exists = false
				resetToCurrent = true
			}
			// The AWK forced-reset path has already replaced every delta with
			// the new connection's current counters. Do not clamp those values
			// against the previous connection's counters. Clamping is only for
			// a long-lived flow whose counters moved backwards without a reset.
			if !resetToCurrent {
				// The original glog_msg() only reports a backwards counter on a
				// long-lived flow. New/reused flows were handled by the reset branch
				// above and are deliberately not diagnosed as counter corruption.
				if counterWentBack && !forcedReset {
					a.glogMessage(fmt.Sprintf("counter went back on a %.0f byte flow: %s (d1=%.0f d2=%.0f q1=%.0f q2=%.0f)",
						float64(f.Bytes[0])+float64(f.Bytes[1]), key,
						float64(f.Bytes[0])-float64(old.Bytes[0]), float64(f.Bytes[1])-float64(old.Bytes[1]),
						float64(f.Packets[0])-float64(old.Packets[0]), float64(f.Packets[1])-float64(old.Packets[1])))
				}
				if f.Bytes[0] < old.Bytes[0] {
					d1 = 0
				}
				if f.Bytes[1] < old.Bytes[1] {
					d2 = 0
				}
				if f.Packets[0] < old.Packets[0] {
					q1 = 0
				}
				if f.Packets[1] < old.Packets[1] {
					q2 = 0
				}
			}
		}
		if !exists && !a.warm && !resetToCurrent && float64(f.Bytes[0])+float64(f.Bytes[1]) > a.cfg.BirthMaxBytes {
			// A genuinely new flow first observed after startup with a very large
			// counter is adopted as a baseline, not charged as fresh traffic.
			a.glogMessage(fmt.Sprintf("adopted flow first seen with %.0f bytes: %s", float64(f.Bytes[0])+float64(f.Bytes[1]), key))
			d1, d2, q1, q2 = 0, 0, 0, 0
		}

		inB, outB := class.inBytes(d1, d2), class.outBytes(d1, d2)
		inP, outP := class.inPackets(q1, q2), class.outPackets(q1, q2)
		if isProxyService {
			// The reference vflow branch calls dev_key() only for a positive
			// byte delta (not for packet-only changes). deviceIdentity() also
			// inserts into dseen, so it must stay inside this guard: otherwise
			// the warm-up baseline manufactures a device with zero traffic.
			if d1 > 0 || d2 > 0 {
				class.deviceKey, class.deviceName, class.deviceIP, class.historyDeviceKey, class.historyDeviceName, class.historyDeviceIP = a.deviceIdentityWithHistory(f.Src)
				row := a.ensureLiveDevice(class.deviceKey, class.deviceName, class.deviceIP)
				row.ViaIn += inB
				row.ViaOut += outB
				if a.cfg.AttrTotals && attrEligible {
					a.noteProxyDevice(class.deviceKey) // vdl[dk]/vul[dk] += ... (bytes only)
					if inB > 0 || inP > 0 {
						a.addProxyDeviceSample(0, class, inB, inP, now)
					}
					if outB > 0 || outP > 0 {
						a.addProxyDeviceSample(1, class, outB, outP, now)
					}
				}
			}
			sniKeys := old.SNIKeys
			if !exists || !(f.snapshotUnchanged || (old.HasConntrackID && f.HasConntrackID && old.ConntrackID == f.ConntrackID)) {
				sniKeys = flowSNITupleKeys(f)
			}
			a.previous[key] = flowBaseline{Bytes: f.Bytes, Packets: f.Packets, ConntrackID: f.ConntrackID, HasConntrackID: f.HasConntrackID, LastSeen: now, LastSeenPoll: a.awkPoll, LastState: f.State, SNIKeys: sniKeys}
			if a.cfg.FastPath && d1 == 0 && d2 == 0 && q1 == 0 && q2 == 0 {
				stageAggregateFastEntry(nextFastEligible, key, aggregateFastEntry{kind: aggregateFastCounted, zeroCount: isZeroCount, proxy: true, class: fastClassPtr(priorFast.class, class)})
			}
			continue
		}
		// Match the legacy aggregator's clientip = lan ? src : dst rule.
		// For router-originated WAN/proxy-upstream flows the client endpoint is
		// the router itself; keeping this address enables DNS maps populated by
		// resolver requests originating on the router to name those flows.
		dnsClientIP := addrString(f.Src)
		if class.inOriginal {
			// The awk reference uses clientip = lan ? src : dst. For an
			// inbound flow lan is false, so this is the ORIGINAL tuple's dst,
			// not reply.src. They are equal for an untranslated connection but
			// differ for DNAT/port-forward flows (public address vs LAN backend).
			dnsClientIP = addrString(f.Dst)
		}
		// The device table is accounted immediately, while app/host attribution
		// may be held briefly for a Netify record or resolved retroactively.
		includeDevice := !a.wifiActive[class.deviceKey]
		if inB+outB+inP+outP > 0 {
			// dev_add() keeps a separate WAN-only counter set for live device
			// rates. It is updated even when Wi-Fi peer counters replace the
			// cumulative device totals for an active station.
			a.addDeviceWANRateTotals(class, inB, outB)
			if includeDevice {
				a.addDeviceTotals(class, inB, outB, inP, outP)
			}
			ctIn += inB
			ctOut += outB
			ctInPackets += inP
			ctOutPackets += outP
		}
		// A previously pending Netify flow is booked as one accumulated
		// acct() operation when its label resolves (or pend_release fires).
		// accountFlowLabels() also transfers that accumulated router amount
		// into the proxy pool, including this poll's delta. Do not add the
		// current delta again in the ordinary router-pool path below.
		wasPendingLabel := a.L().pending[key] != nil
		a.accountFlowLabels(f, key, class, dnsClientIP, inB, outB, inP, outP, now)
		app, appHost, destAlert := a.flowDisplay(key, f)
		if collectNetifyEvents {
			a.netifyFlowEventMu.Lock()
			firstSeen, exists := a.netifyFirstSeen[key]
			if !exists {
				firstSeen = now
			}
			a.netifyFirstSeen[key] = firstSeen
			a.netifyLastSeen[key] = now
			a.netifyFlowEventMu.Unlock()
			event := a.buildNetifyFlowEvent(f, key, class, a.L().flows[key], now, firstSeen, netifyKey)
			a.netifyFlowEventMu.Lock()
			if previousDigest := a.netifyDigests[key]; previousDigest != "" && previousDigest != event.Digest {
				lastSeen := a.netifyLastSeen[key]
				if lastSeen.IsZero() {
					lastSeen = firstSeen
				}
				netifyPurges = append(netifyPurges, NetifyFlowPurgeEvent{
					Type: "purge", Digest: previousDigest, LastSeenAt: lastSeen.UnixMilli(),
				})
			}
			a.netifyDigests[key] = event.Digest
			a.netifyFlowEventMu.Unlock()
			if signature, known := netifyFlowEventDetectionSignature(event); known {
				a.netifyFlowEventMu.Lock()
				if previous, exists := a.netifyDetectionSignatures[key]; exists && previous != signature {
					event.DetectionUpdated = true
				}
				a.netifyDetectionSignatures[key] = signature
				a.netifyFlowEventMu.Unlock()
			}
			netifyEvents = append(netifyEvents, event)
		}
		rin, rout := float64(inB)/elapsed, float64(outB)/elapsed
		if exists {
			rin = old.RateIn*0.5 + rin*0.5
			rout = old.RateOut*0.5 + rout*0.5
		}
		sniKeys := old.SNIKeys
		if !exists || !(f.snapshotUnchanged || (old.HasConntrackID && f.HasConntrackID && old.ConntrackID == f.ConntrackID)) {
			sniKeys = flowSNITupleKeys(f)
		}
		a.previous[key] = flowBaseline{
			Bytes: f.Bytes, Packets: f.Packets, ConntrackID: f.ConntrackID, HasConntrackID: f.HasConntrackID, LastSeen: now,
			LastSeenPoll: a.awkPoll, LastState: f.State, RateIn: rin, RateOut: rout, SNIKeys: sniKeys,
		}
		if a.cfg.FastPath && d1 == 0 && d2 == 0 && q1 == 0 && q2 == 0 && a.L().pending[key] == nil {
			stageAggregateFastEntry(nextFastEligible, key, aggregateFastEntry{kind: aggregateFastCounted, zeroCount: isZeroCount, class: fastClassPtr(priorFast.class, class)})
		}
		if !wasPendingLabel && a.cfg.AttrTotals && a.isRouter(f.Src) && !a.isLAN(f.Dst) && !a.isRouter(f.Dst) && isAttributionApplication(app) {
			// In AWK, acct() (and thus app_name()/rti/rto accounting) is deferred
			// while a flow is waiting for a Netify label in pdage[key]. It is
			// accounted when resolved.
			if a.L().pending[key] == nil {
				// Proxy pools use app_name()'s bounded accounting key, while the
				// visible top_flows row keeps the unbounded app_disp() label.
				proxyApp := a.limitApplicationName(app)
				// acct() inserts rti/rto keys even when every delta is zero;
				// their BusyBox hash walk affects the later qr insertion order.
				a.noteRouterApp(proxyApp)
				if inB > 0 || inP > 0 {
					a.addProxyRouterSample(0, proxyApp, class.remote, inB, inP, rin, now)
				}
				if outB > 0 || outP > 0 {
					a.addProxyRouterSample(1, proxyApp, class.remote, outB, outP, rout, now)
				}
			}
		}
		if d1 > 0 || d2 > 0 || q1 > 0 || q2 > 0 {
			a.syncTopFlowFact(key, rin+rout)
		} else {
			a.decayTopFlowFact(key, rin+rout)
		}
		if rin+rout >= 32 {
			a.flows = append(a.flows, newTrafficChartFlowRow(f, class, app, appHost, destAlert, rin, rout))
			a.flowKeys = append(a.flowKeys, class.deviceKey)
			a.flowIDs = append(a.flowIDs, key)
		}
	}
	if a.cfg.AttrTotals {
		a.matchProxyAttribution(now, elapsed)
	}
	if collectNetifyEvents {
		a.netifyFlowEventMu.Lock()
		a.netifyLastEvents = append(a.netifyLastEvents[:0], netifyEvents...)
		a.netifyFlowEventMu.Unlock()
	}
	// trafficchart-agg protects its generation table from one suspiciously
	// short /proc or conntrack pass. Keep every prior baseline for this pass
	// when more than half of a previously-large table disappeared; a later
	// complete pass can safely decide which flows are truly gone.
	shortRead := a.lastParsedFlowCount > 50 && float64(a.active) < float64(a.lastParsedFlowCount)/2
	if collectNetifyEvents && !shortRead {
		a.netifyFlowEventMu.Lock()
		for key := range a.netifyFirstSeen {
			if seen[key] {
				continue
			}
			lastSeen := a.netifyLastSeen[key]
			if lastSeen.IsZero() {
				lastSeen = a.netifyFirstSeen[key]
			}
			digest := a.netifyDigests[key]
			if digest == "" {
				digest = netifyFlowDigest(key)
			}
			netifyPurges = append(netifyPurges, NetifyFlowPurgeEvent{
				Type: "purge", Digest: digest, LastSeenAt: lastSeen.UnixMilli(),
			})
			delete(a.netifyFirstSeen, key)
			delete(a.netifyLastSeen, key)
			delete(a.netifyDetectionSignatures, key)
			delete(a.netifyDigests, key)
		}
		a.netifyFlowEventMu.Unlock()
	}
	if collectNetifyEvents {
		if a.netifySocket != nil {
			a.netifySocket.Broadcast(netifyEvents, netifyPurges, a.BuildNetifyAgentStatusEvent(now))
		}
	}
	if !shortRead {
		for key, old := range a.previous {
			if !seen[key] && a.awkPoll-old.LastSeenPoll > 3 && now.Sub(old.LastSeen) > a.goneGraceWindow {
				// trafficchart-agg runs this GONE_SWEEP after router_attribute().
				// A pending router flow is still booked into app/host totals, but its
				// acct()->rti/rto write is too late for qr and is cleared next pass.
				a.dropFlowAfterAttribution(key)
				delete(a.previous, key)
			}
		}
	}
	// The shell reports a short conntrack pass only when the next complete
	// pass recovers to at least 80% of the pre-dip count. A naturally ending
	// burst of short-lived flows remains quiet. Keep this state separate from
	// lastParsedFlowCount, which is updated on every successful pass.
	if a.shortDropFrom > 0 {
		if float64(a.active) >= float64(a.shortDropFrom)*0.8 {
			a.glogMessage(fmt.Sprintf("short conntrack pass: %d of %d flows, back to %d in the next pass", a.shortDropCount, a.shortDropFrom, a.active))
		}
		a.shortDropCount, a.shortDropFrom = 0, 0
	}
	if a.lastParsedFlowCount > 50 && float64(a.active) < float64(a.lastParsedFlowCount)/2 {
		a.shortDropCount, a.shortDropFrom = a.active, a.lastParsedFlowCount
	}
	a.lastParsedFlowCount = a.active
	// The original diagnostic keeps a skip-flow counter baseline for three
	// missing polls, then forgets it. A returning flow after that point is
	// treated as a new observation rather than compared with stale counters.
	for key, baseline := range a.skipBaselines {
		if a.skipPollSequence-baseline.lastSeen > 3 {
			delete(a.skipBaselines, key)
		}
	}
	if a.cfg.FastPath {
		a.recycleFastMap(a.fastEligible)
		a.fastEligible = nextFastEligible
	} else {
		a.fastEligible = nil
	}
	a.warm = false
	a.sortTopFlows()
	a.lastCTIn, a.lastCTOut = ctIn, ctOut
	a.lastCTInPackets, a.lastCTOutPackets = ctInPackets, ctOutPackets
	a.ctTotalIn += ctIn
	a.ctTotalOut += ctOut
	a.updateEntityRates(now)
}

// invalidateConntrackFlowAt discards flow-scoped state belonging to one
// conntrack identity before a replacement with the same five-tuple is
// accounted. Poll-pool proxy samples survive as independent byte deltas, just
// as qr/qrp/qv/qvwifi do in the AWK reference. The ctnetlink CTA_ID change is
// the proof of replacement.
func (a *Aggregator) invalidateConntrackFlowAt(key string, now time.Time) {
	if key == "" {
		return
	}
	if baseline, exists := a.previous[key]; exists {
		a.invalidateSNITuples(baseline.SNIKeys[:], now)
		a.dropFlow(key)
		delete(a.previous, key)
	}
}

func (a *Aggregator) resetConntrackGenerationAt(now time.Time) {
	a.invalidateAllSNITuples(now)
	a.netifyFlowEventMu.Lock()
	a.netifyDetectionSignatures = make(map[string]string)
	a.netifyFlowEventMu.Unlock()
	for key := range a.previous {
		a.dropFlow(key)
	}
	a.previous = make(map[string]flowBaseline)
	a.flows = a.flows[:0]
	a.flowKeys = a.flowKeys[:0]
	a.flowIDs = a.flowIDs[:0]
	a.active = 0
	// The AWK router_attribute() poll pools are independent of conntrack
	// table generations and are only aged by ATTR_POLLS. Preserve their
	// pending byte deltas across a confirmed flush.
	a.lastCTIn, a.lastCTOut = 0, 0
	a.lastCTInPackets, a.lastCTOutPackets = 0, 0
	a.rateStaleRun, a.rateStaleGap = 0, 0
	a.rateStaleGapAt = time.Time{}
	a.rateWinEffective = a.cfg.RateWin
	a.fastEligible = make(map[string]aggregateFastEntry)
	a.conntrackGeneration++
}

func (a *Aggregator) classify(f Flow) (trafficClass, bool) {
	srcLAN, dstLAN := a.isLAN(f.Src), a.isLAN(f.Dst)
	srcRouter, dstRouter := a.isRouter(f.Src), a.isRouter(f.Dst)
	replySrcLAN, replySrcRouter := a.isLAN(f.ReplySrc), a.isRouter(f.ReplySrc)

	switch {
	case srcRouter && !dstLAN && !dstRouter:
		a.noteDevice("router")
		return trafficClass{deviceKey: "router", deviceName: "Router", historyDeviceKey: "router", historyDeviceName: "Router", remote: legacyIPv6Short(f.Dst), port: appPort(f, false), remoteKey: appTupleAddrKey(f.Dst)}, true
	case srcLAN && !dstLAN && !dstRouter:
		key, name, displayIP, historyKey, historyName, historyIP := a.deviceIdentityWithHistory(f.Src)
		return trafficClass{deviceKey: key, deviceName: name, deviceIP: displayIP, historyDeviceKey: historyKey, historyDeviceName: historyName, historyDeviceIP: historyIP, remote: legacyIPv6Short(f.Dst), port: appPort(f, false), remoteKey: appTupleAddrKey(f.Dst)}, true
	case !srcLAN && replySrcLAN && !replySrcRouter:
		// dev_key(): an unanswered inbound probe (no reply bytes/packets so
		// far) to an IPv6 address without a known MAC is booked on the Router
		// instead of creating a device named after the raw address. The
		// address is then not remembered as unresolved either.
		if f.ReplySrc.Is6() && f.Bytes[1] == 0 && f.Packets[1] == 0 &&
			a.macOf(hostIdentityAddrKey(f.ReplySrc)) == "" {
			a.noteDevice("router")
			return trafficClass{deviceKey: "router", deviceName: "Router", historyDeviceKey: "router", historyDeviceName: "Router", remote: legacyIPv6Short(f.Src), port: appPort(f, true), inOriginal: true, remoteKey: appTupleAddrKey(f.Src)}, true
		}
		key, name, displayIP, historyKey, historyName, historyIP := a.deviceIdentityWithHistory(f.ReplySrc)
		return trafficClass{deviceKey: key, deviceName: name, deviceIP: displayIP, historyDeviceKey: historyKey, historyDeviceName: historyName, historyDeviceIP: historyIP, remote: legacyIPv6Short(f.Src), port: appPort(f, true), inOriginal: true, remoteKey: appTupleAddrKey(f.Src)}, true
	case !srcLAN && dstRouter:
		a.noteDevice("router")
		return trafficClass{deviceKey: "router", deviceName: "Router", historyDeviceKey: "router", historyDeviceName: "Router", remote: legacyIPv6Short(f.Src), port: appPort(f, true), inOriginal: true, remoteKey: appTupleAddrKey(f.Src)}, true
	default:
		return trafficClass{}, false
	}
}

func (a *Aggregator) isLAN(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	// netip treats IPv4-mapped IPv6 as its embedded IPv4 address for these
	// predicates. trafficchart-agg does not: conntrack's %pI6 text is compared
	// as an expanded IPv6 string, so ::ffff:192.168.1.1 does not match the
	// IPv4 RFC1918 prefix rules. Only native-family addresses get the broad
	// legacy local-address classification below; mapped IPv6 can still match
	// an exact mapped host/GUA key or an explicitly configured mapped prefix.
	if !ip.Is4In6() && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast()) {
		return true
	}
	for _, p := range a.cfg.LANPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	key := hostIdentityAddrKey(ip)
	if a.ipMAC[key] != "" || (ip.Is6() && a.v6id().amac[key] != "") {
		return true
	}
	return a.guaRE != nil && a.guaRE.MatchString(key)
}

func (a *Aggregator) isRouter(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	// Router addresses are exact family-qualified keys in the original AWK
	// rtr[] array. Do not fold IPv4-mapped IPv6 into the embedded IPv4 key.
	return a.cfg.RouterIPs[ip] || a.helperRouterIPs[ip]
}

// addrKey keeps the historical family-collapsing form for callers whose
// contract explicitly treats IPv4-mapped IPv6 as IPv4. AWK host/device and
// flow-tuple maps use their family-preserving key helpers instead.
func addrKey(ip netip.Addr) string {
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if ip.Is6() {
		return expandIPv6(ip)
	}
	return ip.String()
}

// hostIdentityAddrKey follows the original hmac/amac/rtr host namespace:
// IPv4-mapped IPv6 remains a full 128-bit IPv6 key, distinct from its embedded
// IPv4 address. This is intentionally separate from addrKey(), a generic
// family-collapsing helper retained for namespaces that explicitly normalize
// mapped addresses to IPv4; it must not be used for AWK host/device maps.
func hostIdentityAddrKey(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	if ip.Is6() {
		return expandIPv6(ip)
	}
	return addrString(ip)
}

// appTupleAddrKey follows the legacy Netify map tuple identity. Its canonical
// spelling currently matches the family-preserving host identity namespace,
// but it remains a separate helper because the two maps have different
// producers and compatibility contracts.
func appTupleAddrKey(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	if ip.Is6() {
		return expandIPv6(ip)
	}
	return addrString(ip)
}

// legacyIPv6Short reproduces the AWK v6short(v6full(addr)) display form.
// Unlike netip.Addr.String(), it does not compress zero groups; it expands
// eight groups first and removes only their leading zeroes. Host and tuple
// maps keep the full expanded form through their family-preserving key helpers.
func legacyIPv6Short(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	// Keep IPv4-mapped IPv6 in the IPv6 namespace. The original v6full()/
	// v6short() pair expands ::ffff:a.b.c.d to eight groups; unmapping here
	// would change both the displayed remote and the later label key.
	if !ip.Is6() {
		return addrString(ip)
	}
	groups := strings.Split(expandIPv6(ip), ":")
	for i, group := range groups {
		group = strings.TrimLeft(group, "0")
		if group == "" {
			group = "0"
		}
		groups[i] = group
	}
	return strings.Join(groups, ":")
}

// deviceIdentity mirrors dev_key(): resolve the device key for an address and
// apply the 256-device table cap, which redirects further new devices to the
// shared "(other)" device. The key is recorded in dseen at this point.
func (a *Aggregator) deviceIdentity(ip netip.Addr) (key, name, displayIP string) {
	key, name, displayIP, _, _, _ = a.deviceIdentityWithHistory(ip)
	return
}

// deviceIdentityWithHistory keeps the unbounded identity alongside the legacy
// capped key. Live tables continue to honour the 256-device limit; daily
// history uses the raw key so distinct devices are not merged into Other.
func (a *Aggregator) deviceIdentityWithHistory(ip netip.Addr) (key, name, displayIP, historyKey, historyName, historyIP string) {
	historyKey, historyName, historyIP = a.deviceIdentityUncapped(ip)
	key, name, displayIP = historyKey, historyName, historyIP
	if capped := a.capDeviceKey(key); capped != key {
		mac := key
		key = capped
		// dev_key() updates dname only when this MAC has a host name and
		// updates dvip only when the current flow address is IPv4. A cached
		// IPv4 address for the MAC is not enough to create either field here.
		if a.macName[mac] != "" || ip.Is4() {
			a.updateDeviceDisplay(key, name, displayIP)
		}
		if disp, ok := a.deviceDisplay[key]; ok {
			name = disp.name
			displayIP = disp.ip
		} else {
			name, displayIP = key, ""
		}
	}
	return
}

func (a *Aggregator) deviceIdentityUncapped(ip netip.Addr) (key, name, displayIP string) {
	// dev_key() uses the raw conntrack address as its fallback device key.
	// The procfs IPv6 spelling is fully expanded (%pI6), so do not use
	// netip.Addr.String() here (which compresses zero groups and renders
	// IPv4-mapped IPv6 with a dotted tail).
	addr := hostIdentityAddrKey(ip)
	mac := a.macOf(addr)
	if mac == "" {
		firstSeenAt := a.currentPollStart
		if firstSeenAt.IsZero() {
			firstSeenAt = time.Now()
		}
		a.noteUnresolvedV6(ip, firstSeenAt)
	}
	if mac != "" {
		key = mac
		name = a.macName[mac]
		// trafficchart-agg's dev_key() writes dvip[key] from the address
		// currently being classified, not from a MAC-wide inventory lookup.
		if ip.Is4() {
			displayIP = addr
		}
		if name == "" {
			name = displayIP
		}
		if name == "" {
			name = mac
		}
		return
	}
	key, name = addr, addr
	if ip.Is4() {
		displayIP = addr
	}
	return
}

// RefreshHelpers loads identity and delegated IPv6 prefixes without allowing
// a transient helper failure to erase the last known-good snapshot.
func (a *Aggregator) RefreshHelpers(now time.Time) (hostsErr, guaErr error) {
	// main.poll calls RefreshHelpers immediately before PollWithWiFi or
	// PollIncomplete increments awkPoll. The shell increments n at the top of
	// the outer loop, before refresh_hosts()/write_unresolved(), so evaluate
	// unresolved-v6 ages against the generation that is about to be polled.
	poll := a.awkPoll + 1
	if a.lastHosts.IsZero() || now.Sub(a.lastHosts) >= a.cfg.HostsRefresh ||
		(now.Sub(a.lastHosts) >= v6RetryWindow && a.v6UnresolvedNew(now, poll)) {
		a.writeUnresolvedV6(now, poll)
		if hostsErr = a.refreshHosts(); hostsErr == nil {
			a.fastEligible = make(map[string]aggregateFastEntry)
			a.lastHosts = now
			a.learnV6Identity(now)
			a.reconcileResolvedDevices()
		}
	}
	if a.lastGUA.IsZero() || now.Sub(a.lastGUA) >= a.cfg.GUARefresh {
		if guaErr = a.refreshGUA(); guaErr == nil {
			a.fastEligible = make(map[string]aggregateFastEntry)
			a.lastGUA = now
		}
	}
	return hostsErr, guaErr
}

func (a *Aggregator) ReadWiFiSample() (map[string]WiFiCounter, error) {
	rows, err := readWiFiCounters()
	if err != nil {
		return nil, err
	}
	sample := make(map[string]WiFiCounter, len(rows))
	var order []string
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		mac := normalizeMAC(row.MAC)
		if mac == "" {
			continue
		}
		if !seen[mac] {
			seen[mac] = true
			order = append(order, mac)
		}
		v := sample[mac]
		v.MAC = mac
		v.RXBytes += row.RXBytes
		v.TXBytes += row.TXBytes
		v.RXPackets += row.RXPackets
		v.TXPackets += row.TXPackets
		sample[mac] = v
	}
	a.lastWiFiOrder = order
	return sample, nil
}

// WarnWiFiCountersUnavailable mirrors trafficchart-agg's wifi_pass() warning:
// the same fixed diagnostic is sent to the shared glog_msg() channel no more
// than once per 60 seconds. time.Time carries a monotonic component in the
// daemon, so wall-clock corrections do not perturb the throttle interval.
func (a *Aggregator) WarnWiFiCountersUnavailable(now time.Time) {
	if a == nil {
		return
	}
	if a.wifiWarnSet {
		elapsed := now.Sub(a.wifiWarnAt)
		if elapsed >= 0 && elapsed < 60*time.Second {
			return
		}
	}
	a.wifiWarnAt = now
	a.wifiWarnSet = true
	a.guardLogMessage("Wi-Fi station counters unavailable (trafficchart-wifi failed); check iw dev <AP> station dump and the ppe-nss ath11k peer_stats patch")
}

func (a *Aggregator) refreshHosts() error {
	inv, err := collectHostInventory()
	if err != nil {
		return err
	}
	nextIPMAC := make(map[string]string, len(inv.ipMAC))
	nextNames := make(map[string]string, len(inv.macName))
	nextRouter := make(map[netip.Addr]bool, len(inv.router))
	for rawIP, rawMAC := range inv.ipMAC {
		mac := normalizeMAC(rawMAC)
		ip := parseNetAddr(rawIP)
		if mac != "" && ip.IsValid() && !isNonHost(ip) {
			nextIPMAC[hostIdentityAddrKey(ip)] = mac
		}
	}
	for rawMAC, rawName := range inv.macName {
		if mac := normalizeMAC(rawMAC); mac != "" {
			if name := sanitizeDeviceName(rawName); name != "" {
				nextNames[mac] = name
			}
		}
	}
	for rawIP := range inv.router {
		if ip := parseNetAddr(rawIP); ip.IsValid() {
			nextRouter[ip] = true
		}
	}
	a.ipMAC, a.macName = nextIPMAC, nextNames
	// The shipped refresh_hosts() invalidates all three map commit markers
	// after every successful host inventory refresh, even when the neighbour
	// table is byte-for-byte unchanged. This is observable when a producer
	// republishes map contents without changing its marker (or when a prior
	// marker publication failed): the next loader must reread the map file.
	// Keep the identity signatures as a second invalidation path for in-memory
	// MAC-source changes that do not originate in refreshHosts().
	a.dnsMapVersion = ""
	a.dnsOldMapVersion = ""
	a.sniMapVersion = ""
	a.macIPv4 = make(map[string]string)
	for ip, mac := range nextIPMAC {
		if parsed, err := netip.ParseAddr(ip); err == nil && parsed.Is4() && a.macIPv4[mac] == "" {
			a.macIPv4[mac] = ip
		}
	}
	a.helperRouterIPs = nextRouter
	// Preserve the stable diagnostic snapshot without serializing and parsing
	// an intermediate helper protocol inside the daemon.
	if a.cfg.HostsFile != "" {
		if err := atomicWrite(a.cfg.HostsFile, hostInventorySnapshot(inv), 0600); err != nil {
			return err
		}
	}
	return nil
}

func (a *Aggregator) refreshGUA() error {
	pattern, err := ipv6LANPrefixPattern()
	if err != nil {
		return err
	}
	if pattern == "" {
		a.guaRE = nil
		return nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("invalid IPv6 LAN prefix expression: %w", err)
	}
	a.guaRE = re
	return nil
}

func parseNetAddr(raw string) netip.Addr {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}
	}
	// Keep IPv4-mapped IPv6 as IPv6: trafficchart-hosts emits v6full() keys
	// and the aggregator joins them against conntrack's full %pI6 strings.
	return ip
}

func isNonHost(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	// AWK's nonhost() switches to IPv6 textual rules as soon as a colon is
	// present. An IPv4-mapped address is therefore not treated as loopback,
	// link-local or multicast based on its embedded IPv4 value.
	if ip.Is4In6() {
		return false
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip.Is4() {
		v := ip.As4()
		// trafficchart-agg's nonhost() drops 0/8, 127/8, 169.254/16 and
		// 224/4 plus the reserved 240/4 and limited-broadcast range.
		return v[0] == 0 || v[0] == 127 || (v[0] == 169 && v[1] == 254) || v[0] >= 224
	}
	return false
}

func wifiSampleWalk(sample map[string]WiFiCounter, preferredOrder []string) (map[string]WiFiCounter, []string) {
	normalized := make(map[string]WiFiCounter, len(sample))
	for mac, cur := range sample {
		if mac = normalizeMAC(mac); mac != "" {
			normalized[mac] = cur
		}
	}
	macs := preferredOrder
	if len(macs) == 0 {
		macs = make([]string, 0, len(normalized))
		for mac := range normalized {
			macs = append(macs, mac)
		}
		sort.Strings(macs)
	}
	walk := newBusyBoxAWKArray()
	for _, raw := range macs {
		if mac := normalizeMAC(raw); mac != "" {
			if _, ok := normalized[mac]; ok {
				walk.Insert(mac)
			}
		}
	}
	// Production ReadWiFiSample supplies the complete helper output order.
	// Keep fixtures and partial callers deterministic if their order omits a
	// station rather than letting Go map iteration leak into AWK hash chains.
	var missing []string
	for mac := range normalized {
		if !walk.Contains(mac) {
			missing = append(missing, mac)
		}
	}
	sort.Strings(missing)
	for _, mac := range missing {
		walk.Insert(mac)
	}
	return normalized, walk.Keys()
}

func (a *Aggregator) applyWiFiSample(sample map[string]WiFiCounter, order ...[]string) {
	nextActive := make(map[string]bool, len(sample))
	// trafficchart-wifi emits its reduced station map in BusyBox-AWK order;
	// wifi_pass() inserts those rows into a second AWK array and walks that.
	// ReadWiFiSample carries the first order through this second hash walk.
	preferredOrder := a.lastWiFiOrder
	if len(order) > 0 && len(order[0]) > 0 {
		preferredOrder = order[0]
	}
	normalized, macs := wifiSampleWalk(sample, preferredOrder)
	for _, mac := range macs {
		cur := normalized[mac]
		// dseen[] cap: new stations beyond 256 devices are booked on "(other)".
		key := a.capDeviceKey(mac)
		nextActive[mac] = true
		if key == "(other)" {
			nextActive[key] = true
		}
		prev, exists := a.wifiPrev[mac]
		// wifi_pass() only writes dname[key] when hname[mac] exists. It does
		// not populate dvip[key] from the inventory's IPv4 address; that is
		// done by dev_key() while processing conntrack flows. Preserve a
		// previously learned dvip, but do not invent one for a Wi-Fi-only
		// station that has never passed through dev_key().
		if name := sanitizeDeviceName(a.macName[mac]); name != "" {
			a.updateDeviceDisplay(key, name, "")
		}
		display := deviceDisplay{name: mac}
		if known, ok := a.deviceDisplay[key]; ok {
			display = known
		} else if row := a.devices[key]; row != nil {
			display = deviceDisplay{name: row.Name, ip: row.IP}
		} else if row := a.histDevices[key]; row != nil {
			display = deviceDisplay{name: row.Name, ip: row.IP}
		}
		if display.name == "" {
			display.name = key
		}
		drName, drIP := display.name, display.ip
		if key == "(other)" {
			drName, drIP = "(other)", ""
		}
		d := a.devices[key]
		if d == nil {
			d = &DeviceRow{Name: drName, IP: drIP, Top: []any{}}
			a.devices[key] = d
		}
		hd := a.histDevices[key]
		if hd == nil {
			hd = &DeviceRow{Name: drName, IP: drIP, Top: []any{}}
			a.histDevices[key] = hd
		}
		if exists {
			deltaCounter := func(n, old uint64) uint64 {
				if n < old {
					return n
				}
				return n - old
			}
			inB, outB := deltaCounter(cur.TXBytes, prev.TXBytes), deltaCounter(cur.RXBytes, prev.RXBytes)
			inP, outP := deltaCounter(cur.TXPackets, prev.TXPackets), deltaCounter(cur.RXPackets, prev.RXPackets)
			addWiFiCountDeltas(&d.Counts, inB, outB, inP, outP)
			addWiFiCountDeltas(&hd.Counts, inB, outB, inP, outP)
			hd := a.histHour.devices[key]
			if hd == nil {
				hd = &DeviceRow{Name: drName, IP: drIP, Top: []any{}}
				a.histHour.devices[key] = hd
			}
			addWiFiCountDeltas(&hd.Counts, inB, outB, inP, outP)
			dailyKey := boundedDailyHistoryKey(a.histDay.devices, mac)
			dailyName, dailyIP := drName, drIP
			if dailyKey == "(other)" {
				dailyName, dailyIP = "(other)", ""
			}
			dhd := a.histDay.devices[dailyKey]
			if dhd == nil {
				dhd = &DeviceRow{Name: dailyName, IP: dailyIP, Top: []any{}}
				a.histDay.devices[dailyKey] = dhd
			}
			addWiFiCountDeltas(&dhd.Counts, inB, outB, inP, outP)
		}
		a.wifiPrev[mac] = cur
	}
	a.wifiActive = nextActive
}

func (a *Aggregator) appName(f Flow, port uint16) (string, string) {
	fallback := ""
	host := ""
	if len(a.appMap) > 0 && f.Src.IsValid() && f.Dst.IsValid() {
		var k1buf, k2buf [160]byte
		k1 := appendFlowTupleAddrKey(k1buf[:0], f.Protocol, f.Src, f.Dst, f.SrcPort, f.DstPort)
		k2 := appendFlowTupleAddrKey(k2buf[:0], f.Protocol, f.Dst, f.Src, f.DstPort, f.SrcPort)
		for _, k := range [2][]byte{k1, k2} {
			if v, ok := a.appMap[string(k)]; ok {
				if v.Host != "" && host == "" {
					host = v.Host
				}
				if v.App != "" && !strings.EqualFold(v.App, "unknown") {
					if fallback == "" || isGenericApp(fallback) && !isGenericApp(v.App) {
						fallback = v.App
					}
				}
			}
		}
	}
	if fallback == "" {
		fallback = fallbackApp(f.Protocol, port)
	}
	return fallback, host
}

func isGenericApp(app string) bool {
	if isZeroAppLabel(app) {
		return true
	}
	switch strings.ToLower(app) {
	case "http", "https", "http/s", "http/2", "http/3", "ssl/tls", "tls", "ssl", "quic":
		return true
	default:
		return false
	}
}

func (a *Aggregator) limitApplicationName(app string) string {
	if app == "" {
		return app
	}
	if a.appAWKOrder == nil {
		a.appAWKOrder = newBusyBoxAWKArray()
	}
	if !a.appAWKOrder.Contains(app) {
		if a.cfg.AppMax >= 0 && a.appAWKOrder.Len() >= a.cfg.AppMax {
			app = "(other)"
		}
		if !a.appAWKOrder.Contains(app) {
			a.noteApp(app)
		}
	}
	return app
}

func (a *Aggregator) addTotals(app string, c trafficClass, inB, outB, inP, outP uint64, includeDevice bool, resolvedHost ...string) {
	historyHost := c.remote
	if len(resolvedHost) > 0 && strings.TrimSpace(resolvedHost[0]) != "" {
		historyHost = historySafeText(resolvedHost[0])
	}
	historyApp := app
	a.addTotalsWithHistoryKeys(app, historyApp, c, inB, outB, inP, outP, includeDevice, historyHost)
}

// addTotalsWithHistoryKeys keeps the legacy capped keys for live, 5-minute and
// hourly accounting, but writes canonical application/device/host identities
// to the daily accumulator. That prevents APP_MAX, the live 256-device cap and
// HOST_MAX from turning the complete Year view into one backend (other) row.
func (a *Aggregator) addTotalsWithHistoryKeys(app, historyApp string, c trafficClass, inB, outB, inP, outP uint64, includeDevice bool, historyHost string) {
	ac := ensureCounts(a.apps, app)
	a.noteApp(app)
	ac.Warn = ac.Warn || hasWarningMarker(app)
	ac.InBytes += inB
	ac.OutBytes += outB
	ac.InPackets += inP
	ac.OutPackets += outP

	if includeDevice {
		dr := a.devices[c.deviceKey]
		if dr == nil {
			drName, drIP := c.deviceName, c.deviceIP
			if c.deviceKey == "(other)" {
				drName, drIP = "(other)", ""
			}
			dr = &DeviceRow{Name: drName, IP: drIP, Top: []any{}}
			a.devices[c.deviceKey] = dr
		}
		a.noteDevice(c.deviceKey)
		dr.Warn = dr.Warn || hasWarningMarker(app)
		dr.InBytes += inB
		dr.OutBytes += outB
		dr.InPackets += inP
		dr.OutPackets += outP
	}

	if historyHost == "" {
		historyHost = "unknown"
	}
	hostKey := a.ensureHostSlot(historyHost, a.lastPoll)
	hr := a.hosts[hostKey]
	if hr == nil {
		hr = &HostRow{Name: hostKey, IP: c.remote}
		a.hosts[hostKey] = hr
	}
	hr.InBytes += inB
	hr.OutBytes += outB
	hr.InPackets += inP
	hr.OutPackets += outP

	alert := hasWarningMarker(app) || hasWarningMarker(historyHost)
	hr.Name = hostKey
	hr.Warn = hr.Warn || alert
	hac := ensureCounts(a.histApps, app)
	hac.Warn = hac.Warn || hasWarningMarker(app)
	hac.InBytes += inB
	hac.OutBytes += outB
	hac.InPackets += inP
	hac.OutPackets += outP
	if includeDevice {
		hd := a.histDevices[c.deviceKey]
		if hd == nil {
			hdrName, hdrIP := c.deviceName, c.deviceIP
			if c.deviceKey == "(other)" {
				hdrName, hdrIP = "(other)", ""
			}
			hd = &DeviceRow{Name: hdrName, IP: hdrIP, Top: []any{}}
			a.histDevices[c.deviceKey] = hd
		}
		hd.InBytes += inB
		hd.OutBytes += outB
		hd.InPackets += inP
		hd.OutPackets += outP
	}
	if hd := a.histDevices[c.deviceKey]; hd != nil {
		hd.Warn = hd.Warn || alert
	}
	hh := a.histHosts[hostKey]
	if hh == nil {
		hh = &HostRow{Name: hostKey, IP: c.remote}
		a.histHosts[hostKey] = hh
	} else {
		hh.Name = hostKey
	}
	hh.Warn = hh.Warn || alert
	hh.InBytes += inB
	hh.OutBytes += outB
	hh.InPackets += inP
	hh.OutPackets += outP
	// Hourly history deliberately retains the original bounded accounting keys.
	h := a.histHour
	hourApp := ensureCounts(h.apps, app)
	hourApp.Warn = hourApp.Warn || hasWarningMarker(app)
	hourApp.InBytes += inB
	hourApp.OutBytes += outB
	hourApp.InPackets += inP
	hourApp.OutPackets += outP
	if includeDevice {
		hd := h.devices[c.deviceKey]
		if hd == nil {
			hd = &DeviceRow{Name: c.deviceName, IP: c.deviceIP, Top: []any{}}
			h.devices[c.deviceKey] = hd
		}
		hd.InBytes += inB
		hd.OutBytes += outB
		hd.InPackets += inP
		hd.OutPackets += outP
	}
	if hd := h.devices[c.deviceKey]; hd != nil {
		hd.Warn = hd.Warn || alert
	}
	hourHost := h.hosts[hostKey]
	if hourHost == nil {
		hourHost = &HostRow{Name: hostKey, IP: c.remote}
		h.hosts[hostKey] = hourHost
	}
	hourHost.Warn = hourHost.Warn || alert
	hourHost.InBytes += inB
	hourHost.OutBytes += outB
	hourHost.InPackets += inP
	hourHost.OutPackets += outP
	h.in += inB
	h.out += outB

	// Daily history has its own bounded key budget, independent of the legacy
	// live-table limits. This is the source of the Year view's global Top 24.
	daily := a.histDay
	dailyApp := boundedDailyHistoryKey(daily.apps, historyApp)
	dac := ensureCounts(daily.apps, dailyApp)
	dac.Warn = dac.Warn || hasWarningMarker(historyApp) || hasWarningMarker(dailyApp)
	dac.InBytes += inB
	dac.OutBytes += outB
	dac.InPackets += inP
	dac.OutPackets += outP
	historyDeviceKey, historyDeviceName, historyDeviceIP := c.historyDeviceKey, c.historyDeviceName, c.historyDeviceIP
	if historyDeviceKey == "" {
		historyDeviceKey, historyDeviceName, historyDeviceIP = c.deviceKey, c.deviceName, c.deviceIP
	}
	if includeDevice {
		dailyDevice := boundedDailyHistoryKey(daily.devices, historyDeviceKey)
		name, ip := historyDeviceName, historyDeviceIP
		if dailyDevice == "(other)" {
			name, ip = "(other)", ""
		}
		hd := daily.devices[dailyDevice]
		if hd == nil {
			hd = &DeviceRow{Name: name, IP: ip, Top: []any{}}
			daily.devices[dailyDevice] = hd
		} else if dailyDevice != "(other)" {
			if name != "" {
				hd.Name = name
			}
			if ip != "" {
				hd.IP = ip
			}
		}
		hd.InBytes += inB
		hd.OutBytes += outB
		hd.InPackets += inP
		hd.OutPackets += outP
		hd.Warn = hd.Warn || alert
	}
	dailyHost := boundedDailyHistoryKey(daily.hosts, historyHost)
	dh := daily.hosts[dailyHost]
	if dh == nil {
		name, ip := historyHost, c.remote
		if dailyHost == "(other)" {
			name, ip = "(other)", ""
		}
		dh = &HostRow{Name: name, IP: ip}
		daily.hosts[dailyHost] = dh
	}
	dh.Warn = dh.Warn || hasWarningMarker(historyHost) || hasWarningMarker(historyApp)
	dh.InBytes += inB
	dh.OutBytes += outB
	dh.InPackets += inP
	dh.OutPackets += outP
	daily.in += inB
	daily.out += outB
	if a.cfg.Tooltips {
		a.liveRelations.addHistoryRelations(app, c.deviceKey, c.deviceName, hostKey, inB, outB, a.lastPoll)
		if a.cfg.HistoryDetail {
			a.histRelations.addHistoryRelations(app, c.deviceKey, c.deviceName, hostKey, inB, outB, a.lastPoll)
			a.histHour.addHistoryRelations(app, c.deviceKey, c.deviceName, hostKey, inB, outB, a.lastPoll)
			a.histDay.addHistoryRelations(historyApp, historyDeviceKey, historyDeviceName, historyHost, inB, outB, a.lastPoll)
		}
	}
	a.histIn += inB
	a.histOut += outB
}

// addDeviceWANRateTotals mirrors trafficchart-agg's dib_rt/dob_rt counters.
// Unlike cumulative device totals, these counters always come from conntrack,
// including for active Wi-Fi stations whose visible totals are sourced from
// nl80211 peer counters.
func (a *Aggregator) addDeviceWANRateTotals(c trafficClass, inB, outB uint64) {
	dr := a.ensureLiveDevice(c.deviceKey, c.deviceName, c.deviceIP)
	adjustRateCounter(&dr.wanRates, true, float64(inB))
	adjustRateCounter(&dr.wanRates, false, float64(outB))
}

// addDeviceTotals books conntrack deltas in device-only cumulative tables.
// App/host accounting is intentionally separate because label attribution can
// be held until Netify, DNS, SNI or reverse-DNS data arrives.
func (a *Aggregator) addDeviceTotals(c trafficClass, inB, outB, inP, outP uint64) {
	dr := a.ensureLiveDevice(c.deviceKey, c.deviceName, c.deviceIP)
	dr.InBytes += inB
	dr.OutBytes += outB
	dr.InPackets += inP
	dr.OutPackets += outP

	hd := a.histDevices[c.deviceKey]
	if hd == nil {
		hd = &DeviceRow{Name: c.deviceName, IP: c.deviceIP, Top: []any{}}
		a.histDevices[c.deviceKey] = hd
	}
	hd.InBytes += inB
	hd.OutBytes += outB
	hd.InPackets += inP
	hd.OutPackets += outP
	hourDevice := a.histHour.devices[c.deviceKey]
	if hourDevice == nil {
		hourDevice = &DeviceRow{Name: c.deviceName, IP: c.deviceIP, Top: []any{}}
		a.histHour.devices[c.deviceKey] = hourDevice
	}
	hourDevice.InBytes += inB
	hourDevice.OutBytes += outB
	hourDevice.InPackets += inP
	hourDevice.OutPackets += outP

	historyDeviceKey, historyDeviceName, historyDeviceIP := c.historyDeviceKey, c.historyDeviceName, c.historyDeviceIP
	if historyDeviceKey == "" {
		historyDeviceKey, historyDeviceName, historyDeviceIP = c.deviceKey, c.deviceName, c.deviceIP
	}
	dailyDeviceKey := boundedDailyHistoryKey(a.histDay.devices, historyDeviceKey)
	dailyDeviceName, dailyDeviceIP := historyDeviceName, historyDeviceIP
	if dailyDeviceKey == "(other)" {
		dailyDeviceName, dailyDeviceIP = "(other)", ""
	}
	dailyDevice := a.histDay.devices[dailyDeviceKey]
	if dailyDevice == nil {
		dailyDevice = &DeviceRow{Name: dailyDeviceName, IP: dailyDeviceIP, Top: []any{}}
		a.histDay.devices[dailyDeviceKey] = dailyDevice
	}
	dailyDevice.InBytes += inB
	dailyDevice.OutBytes += outB
	dailyDevice.InPackets += inP
	dailyDevice.OutPackets += outP
}

func ensureCounts(m map[string]*Counts, key string) *Counts {
	v := m[key]
	if v == nil {
		v = &Counts{}
		m[key] = v
	}
	return v
}

func delta(current, previous uint64) uint64 {
	if current < previous {
		return current
	}
	return current - previous
}
func isClosingState(s string) bool {
	switch s {
	case "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "FIN_WAIT", "LAST_ACK":
		return true
	}
	return false
}
func appPort(f Flow, inbound bool) uint16 {
	if inbound {
		// The service is the destination of the reply tuple. ReplySPort is
		// the LAN client's ephemeral port for an inbound connection.
		if f.ReplyDPort != 0 {
			return f.ReplyDPort
		}
		return f.DstPort
	}
	if f.DstPort != 0 {
		return f.DstPort
	}
	return f.SrcPort
}
func fallbackApp(proto string, port uint16) string {
	// Keep the older tuple-oriented helper on the same implementation as the
	// active AWK-compatible fbname path. The original only emits [proto/port]
	// below 32768 and has a broader registered-port table than the old copy
	// that used to live here.
	sv := proto + "|" + strconv.Itoa(int(port))
	return fbname(sv, proto)
}

func (a *Aggregator) loadAppsMap() {
	version, present := readAWKMapVersion(a.cfg.AppsMap + ".ver")
	if present && version != "" && version == a.appsMapVersion {
		return
	}

	// load_map() clears every derived Netify index before attempting to read a
	// newly published (or markerless) snapshot. In particular, a failed open
	// after a marker change must not leave tuple labels from the old generation
	// active. The AWK reader also keeps any complete rows read before an I/O
	// error, so publish the parsed prefix rather than rolling back to old data.
	next := make(map[string]appTupleValue)
	rows := make([]appMapIndexRow, 0, 256)
	if f, err := os.Open(a.cfg.AppsMap); err == nil {
		_ = forEachAWKLine(f, func(line string) {
			fields := strings.Split(line, "\t")
			// Original load_map() requires a non-empty tuple key, but it does
			// not require a non-empty application label. Empty labels are
			// important evidence: pair_observe() marks that endpoint incomplete.
			if len(fields) < 2 || fields[0] == "" {
				return
			}
			app := fields[1]
			if isZeroAppLabel(app) {
				app = "Unknown"
			}
			host, kind := "", ""
			if len(fields) >= 3 {
				host = cleanAggregatorAWKHost(fields[2])
			}
			if len(fields) >= 4 {
				kind = fields[3]
			}

			row := appMapIndexRow{App: app, Host: host, Kind: kind}
			key := fields[0]
			kf := strings.Split(key, "|")
			if len(kf) >= 5 && (kf[0] == "tcp" || kf[0] == "udp") {
				sport, okSport := busyBoxAWKDigitNumberKey(kf[3])
				dport, okDPort := busyBoxAWKDigitNumberKey(kf[4])
				if okSport && okDPort {
					// AWK calls pair_observe() for each accepted numeric tuple,
					// even when a port is outside the uint16 range. Its map key
					// uses AWK's numeric string conversion, not strconv.Atoi.
					row.Proto = kf[0]
					row.Src = legacyAggregatorV6Full(kf[1])
					row.Dst = legacyAggregatorV6Full(kf[2])
					row.PairEligible = true
					key = strings.Join([]string{kf[0], row.Src, row.Dst, sport, dport}, "|")
				}
			}
			rows = append(rows, row)

			entry := appTupleValue{App: app, Host: host, Kind: kind}
			// AWK keeps amap[] and ahost[] as separate arrays. A duplicate
			// row with an empty host overwrites amap[key] but does not erase
			// an ahost[key] value learned from an earlier row.
			if strings.IndexByte(key, '|') > 0 {
				if entry.Host == "" {
					entry.Host = next[key].Host
				}
				next[key] = entry
			}
		})
		_ = f.Close()
	}

	changed := len(next) != len(a.appMap) || !equalAppMapIndexRows(rows, a.appMapRows)
	if !changed {
		for key, value := range next {
			if old, ok := a.appMap[key]; !ok || old != value {
				changed = true
				break
			}
		}
	}
	if changed {
		a.appMap = next
		a.appMapRows = rows
		a.appMapGeneration++
	}
	if present && version != "" {
		a.appsMapVersion = version
	} else {
		a.appsMapVersion = ""
	}
}

func equalAppMapIndexRows(a, b []appMapIndexRow) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// busyBoxAWKDigitNumberKey mirrors the legacy (port + 0) expression used
// by trafficchart-agg when constructing apps.map and sni.map tuple keys. The source field
// must contain decimal digits, but the original does not impose a 16-bit
// range. BusyBox awk renders integral values below 2^63 as decimal integers
// and uses its default CONVFMT (%.6g) outside that range.
// legacyAggregatorV6Full mirrors trafficchart-agg's v6full() exactly. Its
// input is not validated as an IP address: non-colon text is only lowercased,
// while colon-containing text is expanded by the original split/pad rules.
// This differs deliberately from canonicalIP(), which validates, strips a
// zone suffix, and unmaps IPv4-mapped IPv6 addresses.
func legacyAggregatorV6Full(raw string) string {
	return legacyV6Full(strings.ToLower(raw), false)
}

// cleanAggregatorAWKHost mirrors clean_host()/is_ip_literal() in the shipped
// trafficchart-agg. In particular, only ASCII space/tab are trimmed, exactly
// one trailing dot is removed, and IPv4-looking numeric names are rejected
// only when all four decimal octets are in the 0..255 range.
func cleanAggregatorAWKHost(raw string) string {
	host := strings.Trim(strings.ToLower(raw), " \t")
	if strings.HasSuffix(host, ".") {
		host = strings.TrimSuffix(host, ".")
	}
	if host == "" || host == "unknown" || host == "none" || host == "n/a" || len(host) > 253 || isAggregatorAWKIPLiteral(host) {
		return ""
	}
	if host[0] == '.' || host[len(host)-1] == '.' || strings.Contains(host, "..") {
		return ""
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return ""
		}
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) < 1 || len(label) > 63 || !isASCIIAlphaNumeric(label[0]) || !isASCIIAlphaNumeric(label[len(label)-1]) {
			return ""
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !isASCIIAlphaNumeric(c) && c != '-' {
				return ""
			}
		}
	}
	return host
}

func isASCIIAlphaNumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func isAggregatorAWKIPLiteral(raw string) bool {
	host := strings.ToLower(raw)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	if zone := strings.LastIndexByte(host, '%'); zone >= 0 {
		host = host[:zone]
	}
	if strings.Contains(host, ":") {
		for i := 0; i < len(host); i++ {
			c := host[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == ':' || c == '.') {
				return false
			}
		}
		return true
	}
	if !strings.Contains(host, ".") {
		return false
	}
	for i := 0; i < len(host); i++ {
		if !((host[i] >= '0' && host[i] <= '9') || host[i] == '.') {
			return false
		}
	}
	octets := strings.Split(host, ".")
	if len(octets) != 4 {
		return false
	}
	for _, octet := range octets {
		if octet == "" {
			return false
		}
		for i := 0; i < len(octet); i++ {
			if octet[i] < '0' || octet[i] > '9' {
				return false
			}
		}
		value, err := strconv.ParseFloat(octet, 64)
		if (err == nil || errors.Is(err, strconv.ErrRange)) && value > 255 {
			return false
		}
	}
	return true
}

// readAWKGetlineRecord returns the first complete AWK getline record and
// whether getline returned a positive record count. An empty file is distinct
// from a file whose first record is a blank line: AWK returns 0 for the former
// and 1 for the latter. Only LF is removed; CR and surrounding whitespace stay.
func readAWKGetlineRecord(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	line, readErr := bufio.NewReader(f).ReadString('\n')
	if readErr != nil && readErr != io.EOF {
		return "", false
	}
	if readErr == io.EOF && len(line) == 0 {
		return "", false
	}
	return strings.TrimSuffix(line, "\n"), true
}

// readAWKMapVersion mirrors one AWK getline from a marker file: it reads
// only the first record and removes only the newline record separator. Spaces,
// tabs, carriage returns, and later records remain significant to the legacy
// string comparison. Missing/empty files return false, matching getline's
// zero result when no record was read.
func readAWKMapVersion(path string) (string, bool) {
	return readAWKGetlineRecord(path)
}

func busyBoxAWKDigitNumberKey(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return "", false
		}
	}
	value, err := strconv.ParseFloat(raw, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return "", false
	}
	if math.IsInf(value, 1) {
		return "inf", true
	}
	if value >= 0 && value < 0x1p63 && math.Trunc(value) == value {
		return strconv.FormatInt(int64(value), 10), true
	}
	return strconv.FormatFloat(value, 'g', 6, 64), true
}

var awkNumericPrefixRE = regexp.MustCompile(`^[\t\r\n ]*[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?`)
var awkHexNumberPrefixRE = regexp.MustCompile(`^[\t\r\n ]*[+-]?0[xX](?:[0-9a-fA-F]+(?:\.[0-9a-fA-F]*)?|\.[0-9a-fA-F]+)(?:[pP][+-]?[0-9]+)?`)

// busyBoxAWKNumericValue mirrors awk's string-to-number conversion for the
// expiry field (expiry = f[6] + 0). In particular, decimal/exponent prefixes
// are accepted, non-numeric strings become zero, and inf/nan retain their
// IEEE comparison behavior.
func busyBoxAWKNumericValue(raw string) float64 {
	trimmed := strings.TrimLeft(raw, " \t\r\n\v\f")
	if value, err := strconv.ParseFloat(trimmed, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		return value
	}
	lower := strings.ToLower(trimmed)
	sign := 1.0
	unsigned := lower
	if strings.HasPrefix(unsigned, "+") {
		unsigned = unsigned[1:]
	} else if strings.HasPrefix(unsigned, "-") {
		sign = -1
		unsigned = unsigned[1:]
	}
	if strings.HasPrefix(unsigned, "inf") {
		return math.Inf(int(sign))
	}
	if strings.HasPrefix(unsigned, "nan") {
		return math.NaN()
	}
	if hex := awkHexNumberPrefixRE.FindString(trimmed); hex != "" {
		if value, ok := parseAWKHexNumber(strings.TrimSpace(hex)); ok {
			return value
		}
	}
	if prefix := awkNumericPrefixRE.FindString(trimmed); prefix != "" {
		if value, err := strconv.ParseFloat(strings.TrimSpace(prefix), 64); err == nil || errors.Is(err, strconv.ErrRange) {
			return value
		}
	}
	return 0
}

// busyBoxAWKLessEqual mirrors BusyBox awk's numeric <= comparison for
// values produced by busyBoxAWKNumericValue. In the shipped BusyBox awk build,
// a NaN left operand compares as <= a finite number (the awk expression used
// by load_sni_map() and load_rdns_map() therefore rejects that row). Go's IEEE
// comparison is false for NaN, so a direct <= would incorrectly retain it.
func busyBoxAWKLessThan(left, right float64) bool {
	return math.IsNaN(left) || math.IsNaN(right) || left < right
}

func busyBoxAWKLessEqual(left, right float64) bool {
	return math.IsNaN(left) || math.IsNaN(right) || left <= right
}

func busyBoxAWKGreaterThan(left, right float64) bool {
	return !math.IsNaN(left) && !math.IsNaN(right) && left > right
}

// parseAWKHexNumber handles the hexadecimal numeric prefixes accepted by
// strtod/BusyBox awk. Go's ParseFloat requires a binary exponent on hexadecimal
// floats, whereas strtod also accepts a bare hexadecimal significand such as
// 0x1.8 (1.5).
func parseAWKHexNumber(raw string) (float64, bool) {
	if value, err := strconv.ParseFloat(raw, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		return value, true
	}
	negative := strings.HasPrefix(raw, "-")
	unsigned := strings.TrimPrefix(strings.TrimPrefix(raw, "+"), "-")
	unsigned = strings.TrimPrefix(strings.TrimPrefix(unsigned, "0x"), "0X")
	if p := strings.IndexAny(unsigned, "pP"); p >= 0 {
		return 0, false // a syntactically incomplete exponent is not consumed
	}
	parts := strings.SplitN(unsigned, ".", 2)
	whole := parts[0]
	frac := ""
	if len(parts) == 2 {
		frac = parts[1]
	}
	digits := whole + frac
	if digits == "" {
		return 0, false
	}
	integer, ok := new(big.Int).SetString(digits, 16)
	if !ok {
		return 0, false
	}
	rational := new(big.Rat).SetInt(integer)
	if len(frac) > 0 {
		denominator := new(big.Int).Exp(big.NewInt(16), big.NewInt(int64(len(frac))), nil)
		rational.Quo(rational, new(big.Rat).SetInt(denominator))
	}
	value, _ := rational.Float64()
	if negative {
		value = -value
	}
	return value, true
}

func timeFromAWKNumericSeconds(value float64) time.Time {
	if math.IsNaN(value) || math.IsInf(value, 0) || value >= 0x1p63 || value < -0x1p63 {
		return time.Time{}
	}
	whole, fraction := math.Modf(value)
	nanos := int64(math.Round(fraction * 1e9))
	if nanos >= 1e9 {
		whole++
		nanos = 0
	} else if nanos <= -1e9 {
		whole--
		nanos = 0
	}
	return time.Unix(int64(whole), nanos)
}

// parseAWKMapDestinationPort mirrors load_sni_map()'s digits-only lexical
// check and numeric 1..65535 range. Leading zeroes are normalized by the
// numeric expression used in the original tuple key.
func parseAWKMapDestinationPort(raw string) (uint16, bool) {
	if raw == "" {
		return 0, false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	normalized := strings.TrimLeft(raw, "0")
	if normalized == "" || len(normalized) > 5 {
		return 0, false
	}
	port, err := strconv.ParseUint(normalized, 10, 16)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return uint16(port), true
}

func sniMapRowExpiry(row sniMapRow) float64 {
	if row.ExpiryUnix != 0 || row.Expiry.IsZero() {
		return row.ExpiryUnix
	}
	return float64(row.Expiry.Unix())
}

func sniMapEntryExpiry(entry sniMapEntry) float64 {
	if entry.ExpiryUnix != 0 || entry.Expiry.IsZero() {
		return entry.ExpiryUnix
	}
	return float64(entry.Expiry.Unix())
}

type sniMapEntry struct {
	Host       string
	Expiry     time.Time
	ExpiryUnix float64 // exact AWK numeric value; supports fractions, Inf and NaN
}

type sniMapRow struct {
	Key        string
	Client     string
	Server     string
	Host       string
	Expiry     time.Time
	ExpiryUnix float64
	UpdatedAt  int64
}

func (a *Aggregator) loadSNIMap(now time.Time) {
	a.loadSNIMapAtEpoch(now.Unix())
}

func (a *Aggregator) loadSNIMapAtEpoch(epochNow int64) {
	a.loadSNIInvalidations()
	if a.sniInvalidationsDirty {
		_ = a.writeSNIInvalidations()
	}
	snapshot := a.captureMetadataForPoll()
	if snapshot != nil && snapshot.SNIPublished {
		if snapshot.SNIMapVersion != a.sniMapVersion {
			// The published SNI rows belong to an immutable capture snapshot.
			// Retain the slice directly instead of copying the entire table on every
			// capture generation; all aggregator indexes below are read-only views.
			a.sniMapRows = snapshot.SNIRows
			a.sniMapGeneration = nextMapGeneration(a.sniMapGeneration)
			a.sniMapVersion = snapshot.SNIMapVersion
		}
	} else {
		version, present := readAWKMapVersion(a.cfg.SNIMap + ".ver")
		shouldRead := !present || version == "" || version != a.sniMapVersion
		if shouldRead {
			rows := make([]sniMapRow, 0, 256)
			if f, openErr := os.Open(a.cfg.SNIMap); openErr == nil {
				_ = forEachAWKLine(f, func(line string) {
					fields := strings.Split(line, "\t")
					if len(fields) < 6 {
						return
					}
					client, server := legacyAggregatorV6Full(fields[0]), legacyAggregatorV6Full(fields[1])
					sport, okSport := busyBoxAWKDigitNumberKey(fields[2])
					dport, okDport := parseAWKMapDestinationPort(fields[3])
					exp := busyBoxAWKNumericValue(fields[5])
					host := cleanAggregatorAWKHost(fields[4])
					if client == "" || server == "" || !okSport || !okDport || busyBoxAWKLessEqual(exp, float64(epochNow)) || host == "" {
						return
					}
					var updatedAt int64
					if len(fields) >= 7 {
						updatedAt, _ = strconv.ParseInt(fields[6], 10, 64)
					}
					key := fmt.Sprintf("%s|%s|%s|%d", client, server, sport, dport)
					rows = append(rows, sniMapRow{Key: key, Client: client, Server: server, Host: host, Expiry: timeFromAWKNumericSeconds(exp), ExpiryUnix: exp, UpdatedAt: updatedAt})
				})
				_ = f.Close()
			}
			a.sniMapRows = rows
			a.sniMapGeneration = nextMapGeneration(a.sniMapGeneration)
			if present && version != "" {
				a.sniMapVersion = version
			} else {
				a.sniMapVersion = ""
			}
		}
	}
	// Rebuild the active lookup indexes only when source rows, invalidations,
	// or an expiry boundary changes. The previous implementation recreated
	// three maps on every aggregator poll even when the SNI source was stable.
	// Keep the earliest live expiry so TTL behavior remains exact without a
	// per-poll full scan.
	if a.sniIndexBuilt && a.sniIndexMapGeneration == a.sniMapGeneration &&
		a.sniIndexInvalidationVer == a.sniInvalidateVersion && float64(epochNow) < a.sniIndexNextExpiry {
		return
	}
	exact := make(map[string]sniMapEntry)
	byClientServer := make(map[string]sniMapEntry)
	ambiguous := make(map[string]bool)
	nextExpiry := math.Inf(1)
	for _, row := range a.sniMapRows {
		expiry := sniMapRowExpiry(row)
		if !(expiry > float64(epochNow)) || a.isSNIInvalidated(row.Key, row.UpdatedAt) {
			continue
		}
		if expiry < nextExpiry {
			nextExpiry = expiry
		}
		entry := sniMapEntry{Host: row.Host, Expiry: row.Expiry, ExpiryUnix: expiry}
		exact[row.Key] = entry
		pair := row.Client + "|" + row.Server
		if old, ok := byClientServer[pair]; ok && old.Host != row.Host {
			ambiguous[pair] = true
		} else if !ambiguous[pair] {
			if !ok || sniMapEntryExpiry(entry) > sniMapEntryExpiry(old) {
				byClientServer[pair] = entry
			}
		}
	}
	a.sniMap, a.sniClientServer, a.sniAmbiguous = exact, byClientServer, ambiguous
	a.sniIndexBuilt = true
	a.sniIndexMapGeneration = a.sniMapGeneration
	a.sniIndexInvalidationVer = a.sniInvalidateVersion
	a.sniIndexNextExpiry = nextExpiry
}

func (a *Aggregator) loadTLSFingerprintMapAtEpoch(epochNow int64) {
	path := a.cfg.TLSFingerprintMap
	if path == "" && a.cfg.OutputDir != "" {
		path = filepath.Join(a.cfg.OutputDir, tlsFingerprintMapFile)
	}
	if snapshot := a.captureMetadataForPoll(); snapshot != nil && snapshot.TLSFingerprintPublished {
		if snapshot.TLSFingerprintVersion != a.tlsFingerprintVersion {
			rows := make(map[string]tlsFingerprintMapEntry, len(snapshot.TLSFingerprints))
			for key, entry := range snapshot.TLSFingerprints {
				if entry.ExpiryUnix > float64(epochNow) && !a.isSNIInvalidated(entry.Key.StringKey(), entry.LearnedAt) {
					rows[key] = entry
				}
			}
			a.tlsFingerprintMap = rows
			a.tlsFingerprintVersion = snapshot.TLSFingerprintVersion
		}
		return
	}
	if path == "" {
		return
	}
	version, present := readAWKMapVersion(path + ".ver")
	shouldRead := !present || version == "" || version != a.tlsFingerprintVersion
	if !shouldRead {
		return
	}
	rows := make(map[string]tlsFingerprintMapEntry)
	if f, err := os.Open(path); err == nil {
		_ = forEachAWKLine(f, func(line string) {
			if len(rows) >= tlsFingerprintMaxRows {
				return
			}
			entry, ok := parseTLSFingerprintMapLine(line, time.Unix(epochNow, 0))
			if !ok || a.isSNIInvalidated(entry.Key.StringKey(), entry.LearnedAt) {
				return
			}
			client := legacyAggregatorV6Full(entry.Key.client)
			server := legacyAggregatorV6Full(entry.Key.server)
			if client == "" || server == "" {
				return
			}
			key := fmt.Sprintf("%s|%s|%d|%d", client, server, entry.Key.sport, entry.Key.dport)
			entry.Key.client, entry.Key.server = client, server
			rows[key] = entry
		})
		_ = f.Close()
	}
	a.tlsFingerprintMap = rows
	if present && version != "" {
		a.tlsFingerprintVersion = version
	} else {
		a.tlsFingerprintVersion = ""
	}
}

func (a *Aggregator) lookupFlowTLSFingerprint(f Flow, now int64) (tlsClientHelloFingerprint, bool) {
	if a == nil || len(a.tlsFingerprintMap) == 0 {
		return tlsClientHelloFingerprint{}, false
	}
	wantTransport := byte('t')
	if f.Protocol == "udp" {
		wantTransport = 'q'
	} else if f.Protocol != "tcp" {
		return tlsClientHelloFingerprint{}, false
	}
	var found tlsClientHelloFingerprint
	var tupleBuf [2]flowAddrTuple
	tupleCount := flowAddrTuplesInto(f, &tupleBuf, true)
	var keyBuf [128]byte
	for i := 0; i < tupleCount; i++ {
		tuple := tupleBuf[i]
		key := appendSNITupleAddrKey(keyBuf[:0], tuple.client, tuple.server, tuple.sport, tuple.dport)
		entry, ok := a.tlsFingerprintMap[string(key)]
		if !ok || entry.ExpiryUnix <= float64(now) || entry.Fingerprint.Transport != wantTransport || a.isSNIInvalidated(entry.Key.StringKey(), entry.LearnedAt) {
			continue
		}
		if found.JA4 != "" {
			if found.JA4 != entry.Fingerprint.JA4 || found.JA3 != entry.Fingerprint.JA3 || found.JA3S != "" && entry.Fingerprint.JA3S != "" && found.JA3S != entry.Fingerprint.JA3S || found.JA4S != "" && entry.Fingerprint.JA4S != "" && found.JA4S != entry.Fingerprint.JA4S {
				return tlsClientHelloFingerprint{}, false
			}
			// Pre-/post-NAT capture views may observe the ClientHello on one
			// interface and the ServerHello on the other. Merge a known JA3S
			// into an otherwise identical tuple rather than allowing a later
			// JA3/JA4-only row to erase the richer response fingerprint.
			if found.JA3S == "" && entry.Fingerprint.JA3S != "" {
				found.JA3S = entry.Fingerprint.JA3S
			}
			if found.JA4S == "" && entry.Fingerprint.JA4S != "" {
				found.JA4S = entry.Fingerprint.JA4S
			}
			if found.NegotiatedVersion == 0 && entry.Fingerprint.NegotiatedVersion != 0 {
				found.NegotiatedVersion = entry.Fingerprint.NegotiatedVersion
			}
			if !found.ServerHelloSeen && entry.Fingerprint.ServerHelloSeen {
				found.Cipher = entry.Fingerprint.Cipher
				found.ServerHelloSeen = true
			}
			if found.ECHVersion == 0 && entry.Fingerprint.ECHVersion != 0 {
				found.ECHVersion = entry.Fingerprint.ECHVersion
			}
			continue
		}
		found = entry.Fingerprint
	}
	return found, found.JA4 != ""
}

type flowAddrTuple struct {
	client netip.Addr
	server netip.Addr
	sport  uint16
	dport  uint16
}

func flowAddrTuplesInto(f Flow, dst *[2]flowAddrTuple, requireDestinationPort bool) int {
	n := 0
	add := func(client, server netip.Addr, sport, dport uint16) {
		if !client.IsValid() || !server.IsValid() || requireDestinationPort && dport == 0 {
			return
		}
		candidate := flowAddrTuple{client: client, server: server, sport: sport, dport: dport}
		for i := 0; i < n; i++ {
			if dst[i] == candidate {
				return
			}
		}
		dst[n] = candidate
		n++
	}
	add(f.Src, f.Dst, f.SrcPort, f.DstPort)
	add(f.ReplyDst, f.ReplySrc, f.ReplyDPort, f.ReplySPort)
	return n
}

type sniFlowTuple struct {
	client string
	server string
	sport  uint16
	dport  uint16
}

// flowSNITuples returns the forward-direction tuples that can be observed by
// the packet capture on either side of NAT. The original tuple is visible
// before translation (normally WAN ingress for DNAT or br-lan egress for
// SNAT). Reversing the conntrack reply tuple yields the forward packet after
// translation (normally br-lan egress for DNAT or WAN egress for SNAT).
//
// Conntrack stores the reply tuple in the opposite direction. Looking it up
// directly (reply.src -> reply.dst) reverses the actual ClientHello tuple and
// also associates the wrong ports whenever NAT rewrites a service/source port.
func flowSNITuples(f Flow) []sniFlowTuple {
	var buf [2]sniFlowTuple
	n := flowSNITuplesInto(f, &buf)
	if n == 0 {
		return nil
	}
	return append([]sniFlowTuple(nil), buf[:n]...)
}

// flowSNITuplesInto fills dst with the distinct original/translated forward
// tuples (at most two) and returns how many were stored. It is the allocation-
// free core of flowSNITuples, used on the per-poll path.
func flowSNITuplesInto(f Flow, dst *[2]sniFlowTuple) int {
	return flowForwardTuplesInto(f, dst, true)
}

// flowForwardTuplesInto builds the distinct forward-direction views observed
// before and after NAT. SNI/TLS/DPI map lookups require a destination port;
// GTP metadata preserves the older tuple helper's address-only validity rule.
func flowForwardTuplesInto(f Flow, dst *[2]sniFlowTuple, requireDestinationPort bool) int {
	n := 0
	add := func(client, server netip.Addr, sport, dport uint16) {
		if !client.IsValid() || !server.IsValid() || requireDestinationPort && dport == 0 {
			return
		}
		candidate := sniFlowTuple{client: appTupleAddrKey(client), server: appTupleAddrKey(server), sport: sport, dport: dport}
		for i := 0; i < n; i++ {
			if dst[i] == candidate {
				return
			}
		}
		dst[n] = candidate
		n++
	}
	add(f.Src, f.Dst, f.SrcPort, f.DstPort)
	add(f.ReplyDst, f.ReplySrc, f.ReplyDPort, f.ReplySPort)
	return n
}

// lookupFlowSNI tries exact and client/server-scoped SNI keys for both the
// original and translated forward tuples. A disagreement between the two
// capture perspectives is treated as ambiguous rather than silently choosing
// one hostname. The global server-IP fallback is considered only afterwards
// and uses the classified remote endpoint when the caller supplies it, matching
// trafficchart-agg's rawrem key for both outbound and WAN-initiated flows.
func (a *Aggregator) lookupFlowSNI(f Flow, hh, hsrc string, now int64, remoteKeys ...string) string {
	if a == nil {
		return ""
	}
	e := a.L()
	if len(a.sniMap) == 0 && len(a.sniClientServer) == 0 && (!(hh == "" || hsrc == "rdns") || !a.cfg.DNSAnyClient || len(e.sniIP) == 0) {
		return ""
	}
	var tupleBuf [2]flowAddrTuple
	tupleCount := flowAddrTuplesInto(f, &tupleBuf, true)
	tuples := tupleBuf[:tupleCount]
	if len(tuples) == 0 {
		return ""
	}
	var keyBuf [128]byte
	if f.Protocol == "tcp" && len(a.sniMap) > 0 {
		host := ""
		for _, tuple := range tuples {
			key := appendSNITupleAddrKey(keyBuf[:0], tuple.client, tuple.server, tuple.sport, tuple.dport)
			entry, ok := a.sniMap[string(key)]
			if !ok || sniMapEntryExpiry(entry) <= float64(now) {
				continue
			}
			if host != "" && host != entry.Host {
				return "" // pre-/post-NAT observations disagree
			}
			host = entry.Host
		}
		if host != "" {
			return host
		}
	}

	// Exact source-port matches are preferred. If NAT recreated the tuple or
	// changed a client port, use a pair-only name only when both NAT views agree.
	if len(a.sniClientServer) > 0 {
		pairHost := ""
		for _, tuple := range tuples {
			pair := appendSNIPairAddrKey(keyBuf[:0], tuple.client, tuple.server)
			if a.sniAmbiguous[string(pair)] {
				continue
			}
			entry, ok := a.sniClientServer[string(pair)]
			if !ok || sniMapEntryExpiry(entry) <= float64(now) {
				continue
			}
			if pairHost != "" && pairHost != entry.Host {
				return ""
			}
			pairHost = entry.Host
		}
		if pairHost != "" {
			return pairHost
		}
	}

	if (hh == "" || hsrc == "rdns") && a.cfg.DNSAnyClient && len(e.sniIP) > 0 {
		// The global server-IP fallback must use the same remote endpoint that
		// classify() assigned to the host row. For WAN-initiated/DNAT flows this
		// is the original source (the remote peer), not either forward-tuple
		// destination. Looking only at tuple.server therefore misses inbound
		// traffic whose remote peer is the server IP learned by SNI.
		if len(remoteKeys) > 0 && remoteKeys[0] != "" {
			remote := remoteKeys[0]
			if e.sniIPAmb[remote] {
				return ""
			}
			entry, ok := e.sniIP[remote]
			if !ok || sniMapEntryExpiry(entry) <= float64(now) {
				return ""
			}
			return entry.Host
		}
		globalHost := ""
		for _, tuple := range tuples {
			srv := appendAppTupleAddr(keyBuf[:0], tuple.server)
			if e.sniIPAmb[string(srv)] {
				continue
			}
			entry, ok := e.sniIP[string(srv)]
			if !ok || sniMapEntryExpiry(entry) <= float64(now) {
				continue
			}
			if globalHost != "" && globalHost != entry.Host {
				return ""
			}
			globalHost = entry.Host
		}
		return globalHost
	}
	return ""
}

func (a *Aggregator) resolveSNI(f Flow, class trafficClass) string {
	remote := class.remoteKey
	if remote == "" {
		remote = class.remote
	}
	if remote == "" {
		if class.inOriginal {
			remote = appTupleAddrKey(f.Src)
		} else {
			remote = appTupleAddrKey(f.Dst)
		}
	}
	return a.lookupFlowSNI(f, "", "", a.effectiveEpochNow(time.Now()), remote)
}

// UpdateTC applies one cumulative qdisc/sysfs sample. Byte and shaper-health
// counters have independent baselines so a temporarily missing metric does not
// invalidate the opposite direction or discard a healthy counter generation.
func (a *Aggregator) UpdateTC(sample TCResult) {
	a.tcFragment = sample.Fragment
	now := sample.SampledAt
	if now.IsZero() {
		now = time.Now()
	}
	accountingAt := sample.AccountingAt
	if accountingAt.IsZero() {
		accountingAt = now
	}
	if sample.TopologyID != "" {
		// The shell helper exposes topology only in the JSON fragment. Its
		// trafficchart-agg accounting does not reset baselines on a fingerprint
		// change: each counter independently applies the normal decrease rule
		// (new generation delta = current counter). Keep the ID for diagnostics,
		// but never let it change observable counter/rate behavior.
		a.tcTopologyID = sample.TopologyID
		a.tcTopologyKnown = true
	}
	prevRX, prevTX := a.tcPrevRX, a.tcPrevTX
	prevRXPackets, prevTXPackets := a.tcPrevRXPackets, a.tcPrevTXPackets
	// trafficchart-agg resets tcpk_*_prev when a packet counter disappears.
	// Keep the last numeric baseline for diagnostics, but do not compute a
	// delta across the missing poll when that counter next reappears.
	if !a.tcPrevRXPacketsValid {
		prevRXPackets = nil
	}
	if !a.tcPrevTXPacketsValid {
		prevTXPackets = nil
	}
	dt := now.Sub(a.tcPrevAt).Seconds()
	var deltaRX, deltaTX float64
	var haveDeltaRX, haveDeltaTX bool
	if dt <= 0 || dt > 60 {
		dt = a.cfg.Interval.Seconds()
	}
	if dt <= 0 {
		dt = 1
	}
	if sample.RXBytes != nil {
		if a.tcPrevRX != nil {
			deltaRX = busyBoxAWKCounterDelta(*sample.RXBytes, *a.tcPrevRX)
			a.tcTotalRX += deltaRX
			haveDeltaRX = true
		}
		v := *sample.RXBytes
		a.tcPrevRX = &v
	}
	if sample.TXBytes != nil {
		if a.tcPrevTX != nil {
			deltaTX = busyBoxAWKCounterDelta(*sample.TXBytes, *a.tcPrevTX)
			a.tcTotalTX += deltaTX
			haveDeltaTX = true
		}
		v := *sample.TXBytes
		a.tcPrevTX = &v
	}
	if sample.RXPackets != nil {
		v := *sample.RXPackets
		a.tcPrevRXPackets = &v
		a.tcPrevRXPacketsValid = true
	} else {
		a.tcPrevRXPacketsValid = false
	}
	if sample.TXPackets != nil {
		v := *sample.TXPackets
		a.tcPrevTXPackets = &v
		a.tcPrevTXPacketsValid = true
	} else {
		a.tcPrevTXPacketsValid = false
	}
	if sample.RXDropped != nil {
		if d, ok := counterDeltaOptional(sample.RXDropped, a.tcPrevRXDrop); ok {
			a.tcShaperTotals.RX[0] += d
		}
		v := *sample.RXDropped
		a.tcPrevRXDrop = &v
	}
	if sample.RXECN != nil {
		if d, ok := counterDeltaOptional(sample.RXECN, a.tcPrevRXECN); ok {
			a.tcShaperTotals.RX[1] += d
		}
		v := *sample.RXECN
		a.tcPrevRXECN = &v
	}
	if sample.TXDropped != nil {
		if d, ok := counterDeltaOptional(sample.TXDropped, a.tcPrevTXDrop); ok {
			a.tcShaperTotals.TX[0] += d
		}
		v := *sample.TXDropped
		a.tcPrevTXDrop = &v
	}
	if sample.TXECN != nil {
		if d, ok := counterDeltaOptional(sample.TXECN, a.tcPrevTXECN); ok {
			a.tcShaperTotals.TX[1] += d
		}
		v := *sample.TXECN
		a.tcPrevTXECN = &v
	}
	a.syncTCShaperHistory()
	if sample.RXBacklog != nil {
		backlog := float64(*sample.RXBacklog)
		if backlog > a.tcHistory.RX[2] {
			a.tcHistory.RX[2] = backlog
		}
		if backlog > a.histHour.shaper.RX[2] {
			a.histHour.shaper.RX[2] = backlog
		}
		if backlog > a.histDay.shaper.RX[2] {
			a.histDay.shaper.RX[2] = backlog
		}
	}
	if sample.TXBacklog != nil {
		backlog := float64(*sample.TXBacklog)
		if backlog > a.tcHistory.TX[2] {
			a.tcHistory.TX[2] = backlog
		}
		if backlog > a.histHour.shaper.TX[2] {
			a.histHour.shaper.TX[2] = backlog
		}
		if backlog > a.histDay.shaper.TX[2] {
			a.histDay.shaper.TX[2] = backlog
		}
	}
	a.tcHaveSample = sample.RXBytes != nil && sample.TXBytes != nil
	// tc_t0 is set by the first successful TC helper observation, even when
	// that observation has no usable byte counters. tc_rn advances only for a
	// paired RX/TX byte sample, exactly as in trafficchart-agg.
	if !a.tcRateStarted {
		a.tcRateStarted = true
		a.tcRateStart = now
	}
	pairedBytes := sample.RXBytes != nil && sample.TXBytes != nil
	// tc_update() computes its link rate with the previous win_eff. The AWK
	// sync_track() call happens later, at the end of rates_update(), and only
	// changes win_eff for the next outer poll. Preserve that ordering here.
	a.updateTCRates(now, pairedBytes)
	if len(a.rateSnapshots) > 0 {
		// rates_update(tn) is called after tc_update(), with tn at the midpoint
		// of the outer-loop start and parse_pass() completion. main passes that
		// uptime-domain value as AccountingAt; TC rates above keep SampledAt.
		a.rateSnapshots[len(a.rateSnapshots)-1].at = accountingAt
		a.recomputeEntityRates(accountingAt)
	}
	if pairedBytes {
		// sync_track() first copies the global CT/TC totals into gd_ct/gd_tc and
		// returns whenever gd_init is false. A partial/no-TC poll also clears
		// gd_init. Therefore the first complete sample after startup, a partial
		// sample, or hist_reset() is a baseline only; it must not start an
		// offload-stale run from deltas accumulated since the previous pair.
		if !a.rateSyncInitialized {
			a.rateSyncInitialized = true
		} else {
			a.updateAdaptiveRateWindow(now, a.ratePollSeconds, deltaRX+deltaTX, haveDeltaRX || haveDeltaTX)
		}
	} else {
		// sync_track() is called on every outer poll and sets gd_init=0 when
		// tc_update() did not observe both byte directions.
		a.rateSyncInitialized = false
	}
	if a.linkAccount == nil {
		a.linkAccount.resetRuntime()
	}
	a.linkAccount.updateWithConntrackValidity(accountingAt, sample, a.lastCTIn, a.lastCTOut, a.lastCTInPackets, a.lastCTOutPackets, a.conntrackPollValid,
		prevRX, prevTX, prevRXPackets, prevTXPackets)
	if err := a.linkAccount.saveCalibration(filepath.Join(a.cfg.OutputDir, "l2.cal")); err != nil {
		// Calibration is auxiliary: a storage failure must not break live traffic accounting.
	}
	a.tcPrevAt = now
}

// syncTCShaperHistory derives each open tier from the same global AWK totals
// and the tier's saved ssh_* baseline. Summing local per-bucket deltas is not
// equivalent once a large global double is above 2^53: a +1 update can be
// rounded away globally even though a local zero-based bucket would retain it.
func (a *Aggregator) syncTCShaperHistory() {
	for i := 0; i < 2; i++ { // drop and ECN totals; backlog is a per-bucket maximum
		a.tcHistory.RX[i] = a.tcShaperTotals.RX[i] - a.tcHistoryShaperBase.RX[i]
		a.tcHistory.TX[i] = a.tcShaperTotals.TX[i] - a.tcHistoryShaperBase.TX[i]
		a.histHour.shaper.RX[i] = a.tcShaperTotals.RX[i] - a.histHour.shaperBase.RX[i]
		a.histHour.shaper.TX[i] = a.tcShaperTotals.TX[i] - a.histHour.shaperBase.TX[i]
		a.histDay.shaper.RX[i] = a.tcShaperTotals.RX[i] - a.histDay.shaperBase.RX[i]
		a.histDay.shaper.TX[i] = a.tcShaperTotals.TX[i] - a.histDay.shaperBase.TX[i]
	}
}

func counterDeltaOptional(current, previous *uint64) (float64, bool) {
	if current == nil || previous == nil {
		return 0, false
	}
	return busyBoxAWKCounterDelta(*current, *previous), true
}

func (a *Aggregator) BuildSnapshot(now time.Time, _ time.Duration) Snapshot {
	a.syncHostAWKOrder()
	a.refreshLiveTooltipRowsIfDue()
	win := int(a.rateWinEffective.Seconds() + 0.5)
	if win < 1 {
		win = int(a.cfg.RateWin.Seconds() + 0.5)
	}
	if win < 1 {
		win = 1
	}
	interval := a.cfg.Interval.Seconds()
	if interval <= 0 {
		interval = 1
	}
	frag := a.tcFragment
	if frag.Backend == "" {
		frag = TCFragment{Backend: "generic", WAN: []tcWANJSON{}, Shapers: []tcPerWANShaper{}, Shaper: TCFragmentShaper{RX: map[string]any{}, TX: map[string]any{}}}
	}
	if frag.WAN == nil {
		frag.WAN = []tcWANJSON{}
	}
	if frag.Shapers == nil {
		frag.Shapers = []tcPerWANShaper{}
	}
	if frag.Shaper.RX == nil {
		frag.Shaper.RX = map[string]any{}
	}
	if frag.Shaper.TX == nil {
		frag.Shaper.TX = map[string]any{}
	}
	unRX, unTX, unRXBytes, unTXBytes, unRXConf, unTXConf, l2, l2Mode, l2N, l2Min, hm, hmN, tcpk, l2Raw := a.linkAccount.output()
	load := a.loadStatus
	load.Entries = a.active
	if load.IntervalMax <= 0 && !a.cfg.IntervalMaxDisplaySet {
		load.IntervalMax = int(a.cfg.IntervalMax.Seconds())
	}
	// trafficchart-agg starts load_interval/load_work_ms at AWK numeric zero
	// and emits the first classes object before the first adaptive update.
	if !a.loadStatusSet {
		load.Interval = 0
		load.WorkMS = 0
		load.Saturated = 0
	}
	return Snapshot{
		Since: a.since.Unix(), Up: ReadUptime(), Flows: a.active,
		Rate: Rate{Win: win, TC: boolInt(a.tcHaveSample), RX: a.tcRateRX, TX: a.tcRateTX,
			CTRX: a.rateCTRX, CTTX: a.rateCTTX,
			UnRX: unRX, UnTX: unTX, UnRXBytes: unRXBytes, UnTXBytes: unTXBytes,
			UnRXConf: unRXConf, UnTXConf: unTXConf, L2: l2, L2Mode: l2Mode, L2N: l2N,
			L2Min: l2Min, L2Raw: l2Raw, HM: hm, HMN: hmN, TCPK: tcpk,
			SkipBytes: a.skipBytes, SkipTop: a.skipTopRows(), NoCount: a.noCount},
		Load:    load,
		Persist: a.persistenceStatus(), Apps: a.apps, Devices: foldLiveDevices(a.devices, a.cfg.RowKeep, a.awkOrders().devices), Hosts: foldLiveHosts(a.hosts, a.cfg.RowKeep, a.hostAWKOrder.Keys()), TopFlows: a.flows,
		TCDiag: frag.TCDiag, Backend: frag.Backend, PPEHW: frag.PPEHW,
		Iface:  TCFragmentIface{Name: frag.Iface.Name, RXBytes: frag.Iface.RXBytes, TXBytes: frag.Iface.TXBytes, RXSource: frag.Iface.RXSource, TXSource: frag.Iface.TXSource},
		Shaper: TCFragmentShaper{RX: frag.Shaper.RX, TX: frag.Shaper.TX},
		SQM:    TCFragmentSQM{UploadKbit: frag.SQM.UploadKbit, DownloadKbit: frag.SQM.DownloadKbit},
		WAN:    frag.WAN, Shapers: frag.Shapers,
	}
}

// syncTopFlowFact mirrors insertion/removal in AWK's persistent `fact`
// associative array. AWK inserts on an active flow, then removes rows whose
// smoothed rate falls below 32 B/s during the same poll.
func (a *Aggregator) decayTopFlowFact(key string, rate float64) {
	if a.flowAWKOrder != nil && rate < 32 {
		a.flowAWKOrder.Delete(key)
	}
}

func (a *Aggregator) syncTopFlowFact(key string, rate float64) {
	if key == "" {
		return
	}
	if a.flowAWKOrder == nil {
		a.flowAWKOrder = newBusyBoxAWKArray()
	}
	a.flowAWKOrder.Insert(key)
	if rate < 32 {
		a.flowAWKOrder.Delete(key)
	}
}

type topFlowSortItem struct {
	flow FlowRow
	key  string
	id   string
}

func (a *Aggregator) sortTopFlows() {
	if len(a.flows) <= 1 {
		return
	}
	if a.sortTopFlowsSelect() {
		return
	}
	a.sortTopFlowsFull()
}

type topFlowRankPair struct {
	idx  int32
	rank int
}

const topFlowKeep = 25

// sortTopFlowsSelect produces exactly what sortTopFlowsFull produces, without
// sorting every flow: only the topFlowKeep best remain, so it finds the keep-th
// score, takes every flow scoring at least that, and orders just those by
// (score desc, BusyBox walk rank asc, input index asc). That is the stable
// result of the full path whenever its comparator is a strict weak order. It
// returns false without touching any state when that is not guaranteed (a NaN
// score, or a candidate without a walk rank) so the full path decides.
func (a *Aggregator) sortTopFlowsSelect() bool {
	n := len(a.flows)
	scores := a.topFlowScoreBuf[:0]
	if cap(scores) < n {
		scores = make([]float64, 0, n)
	}
	var top [topFlowKeep]float64 // keep largest scores, descending
	nt := 0
	for i := range a.flows {
		sc := a.flows[i].InBPS + a.flows[i].OutBPS
		if sc != sc {
			a.topFlowScoreBuf = scores[:0]
			return false
		}
		scores = append(scores, sc)
		if nt < topFlowKeep || sc > top[nt-1] {
			pos := nt
			for pos > 0 && top[pos-1] < sc {
				pos--
			}
			if nt < topFlowKeep {
				nt++
			}
			copy(top[pos+1:nt], top[pos:nt-1])
			top[pos] = sc
		}
	}
	a.topFlowScoreBuf = scores[:0]
	threshold := top[nt-1] // keep-th largest score (or smallest when n < keep)
	cands := a.topFlowCandBuf[:0]
	for i, sc := range scores {
		if sc >= threshold {
			cands = append(cands, int32(i))
		}
	}
	a.topFlowCandBuf = cands[:0]

	idOf := func(i int32) string {
		if int(i) < len(a.flowIDs) {
			return a.flowIDs[i]
		}
		return ""
	}
	// Order by (score desc, input index asc): a total order, so any sort gives
	// the same sequence. Walk ranks only break ties between equal scores.
	slices.SortFunc(cands, func(x, y int32) int {
		switch {
		case scores[x] > scores[y]:
			return -1
		case scores[x] < scores[y]:
			return 1
		}
		return cmp.Compare(x, y)
	})
	if a.flowAWKOrder != nil && a.flowAWKOrder.count > 0 {
		// Only candidates sharing a score with another candidate need a rank;
		// a lone score cannot tie with anything outside the candidates either,
		// because everything else scores strictly lower.
		tied := false
		for k := 1; k < len(cands); k++ {
			if scores[cands[k]] == scores[cands[k-1]] {
				tied = true
				break
			}
		}
		if tied {
			if a.topFlowRankBuf == nil {
				a.topFlowRankBuf = make(map[string]int)
			} else {
				clear(a.topFlowRankBuf)
			}
			rank := a.topFlowRankBuf
			for k := range cands {
				if (k > 0 && scores[cands[k]] == scores[cands[k-1]]) || (k+1 < len(cands) && scores[cands[k]] == scores[cands[k+1]]) {
					rank[idOf(cands[k])] = -1
				}
			}
			need := len(rank)
			idx := 0
			a.flowAWKOrder.Range(func(key string) bool {
				if r, ok := rank[key]; ok && r < 0 {
					rank[key] = idx
					need--
				}
				idx++
				return need > 0
			})
			if need > 0 {
				return false // a tied candidate has no walk rank: let the full path decide
			}
			for lo := 0; lo < len(cands); {
				hi := lo + 1
				for hi < len(cands) && scores[cands[hi]] == scores[cands[lo]] {
					hi++
				}
				if hi-lo > 1 {
					// Look each rank up once, then sort (rank, index) pairs.
					pairs := a.topFlowPairBuf[:0]
					for _, ci := range cands[lo:hi] {
						pairs = append(pairs, topFlowRankPair{idx: ci, rank: rank[idOf(ci)]})
					}
					slices.SortFunc(pairs, func(x, y topFlowRankPair) int {
						if x.rank != y.rank {
							return cmp.Compare(x.rank, y.rank)
						}
						return cmp.Compare(x.idx, y.idx)
					})
					for k, pr := range pairs {
						cands[lo+k] = pr.idx
					}
					a.topFlowPairBuf = pairs[:0]
				}
				lo = hi
			}
		}
	}
	if len(cands) > topFlowKeep {
		cands = cands[:topFlowKeep]
	}
	items := a.topFlowSortBuf[:0]
	for _, ci := range cands {
		it := topFlowSortItem{flow: a.flows[ci]}
		if int(ci) < len(a.flowKeys) {
			it.key = a.flowKeys[ci]
		}
		if int(ci) < len(a.flowIDs) {
			it.id = a.flowIDs[ci]
		}
		items = append(items, it)
	}
	a.flows = a.flows[:0]
	a.flowKeys = a.flowKeys[:0]
	a.flowIDs = a.flowIDs[:0]
	for _, item := range items {
		a.flows = append(a.flows, item.flow)
		a.flowKeys = append(a.flowKeys, item.key)
		a.flowIDs = append(a.flowIDs, item.id)
	}
	clear(items) // do not retain flow rows between polls
	a.topFlowSortBuf = items[:0]
	return true
}

func (a *Aggregator) sortTopFlowsFull() {
	if len(a.flows) <= 1 {
		return
	}
	items := a.topFlowSortBuf[:0]
	if cap(items) < len(a.flows) {
		items = make([]topFlowSortItem, len(a.flows))
	} else {
		items = items[:len(a.flows)]
	}
	for i := range a.flows {
		key := ""
		if i < len(a.flowKeys) {
			key = a.flowKeys[i]
		}
		id := ""
		if i < len(a.flowIDs) {
			id = a.flowIDs[i]
		}
		items[i] = topFlowSortItem{flow: a.flows[i], key: key, id: id}
	}
	sort.SliceStable(items, func(i, j int) bool {
		return items[i].flow.InBPS+items[i].flow.OutBPS > items[j].flow.InBPS+items[j].flow.OutBPS
	})
	hasRateTie := false
	for i := 1; i < len(items); i++ {
		if items[i-1].flow.InBPS+items[i-1].flow.OutBPS == items[i].flow.InBPS+items[i].flow.OutBPS {
			hasRateTie = true
			break
		}
	}
	// AWK's `for (k in fact)` walks the persistent BusyBox hash table,
	// not conntrack input order. Equal-score candidates retain that hash-walk
	// order because the reference insertion test is strictly greater-than.
	if hasRateTie && a.flowAWKOrder != nil && a.flowAWKOrder.count > 0 {
		if a.topFlowRankBuf == nil {
			a.topFlowRankBuf = make(map[string]int, len(items))
		} else {
			clear(a.topFlowRankBuf)
		}
		rank := a.topFlowRankBuf
		idx := 0
		a.flowAWKOrder.Range(func(key string) bool {
			rank[key] = idx
			idx++
			return true
		})
		sort.SliceStable(items, func(i, j int) bool {
			si := items[i].flow.InBPS + items[i].flow.OutBPS
			sj := items[j].flow.InBPS + items[j].flow.OutBPS
			if si != sj {
				return si > sj
			}
			ri, iok := rank[items[i].id]
			rj, jok := rank[items[j].id]
			if iok && jok {
				return ri < rj
			}
			return false
		})
	}
	a.topFlowSortBuf = items
	if len(items) > 25 {
		items = items[:25]
	}
	a.flows = a.flows[:0]
	a.flowKeys = a.flowKeys[:0]
	a.flowIDs = a.flowIDs[:0]
	for _, item := range items {
		a.flows = append(a.flows, item.flow)
		a.flowKeys = append(a.flowKeys, item.key)
		a.flowIDs = append(a.flowIDs, item.id)
	}
}

func (a *Aggregator) WriteSnapshot(s Snapshot) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(a.cfg.OutputDir, "classes.json"), append(data, '\n'), 0600)
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".trafficchart-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (a *Aggregator) WriteHistory(now time.Time) error {
	return a.writeHistoryTier(0, now)
}

func historyKey(s string) string {
	if s == "(other)" {
		return s
	}
	warn := hasWarningMarker(s)
	if warn {
		s = strings.TrimSuffix(s, warningMarker)
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-', r == ':':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if warn {
		b.WriteString(warningMarker)
	}
	return b.String()
}

func (a *Aggregator) Reset(now time.Time) {
	a.since = now
	a.pollSequence = 0
	a.tooltipLastPoll = 0
	a.tooltipInitialized = false
	if a.lbl != nil {
		// hist_reset() discards only buffered pending deltas (pend_clear);
		// flow labels, source/version checks and giveup state remain attached
		// to the still-live conntrack tuple.
		a.lbl.reset()
	}
	a.apps = make(map[string]*Counts)
	a.devices = make(map[string]*DeviceRow)
	a.hosts = make(map[string]*HostRow)
	// hist_reset() clears the AWK dname[]/dvip[] display caches while
	// retaining the host inventory (hname/hmac) and Wi-Fi counter baselines.
	// deviceDisplay is the Go equivalent of those two per-generation caches.
	a.deviceDisplay = make(map[string]deviceDisplay)
	a.hostLastSeenPoll = make(map[string]uint64)
	a.hostAWKOrder = newBusyBoxAWKArray()
	a.appAWKOrder = newBusyBoxAWKArray()
	a.deviceAWKOrder = newBusyBoxAWKArray()
	a.hostGCLastPoll, a.hostGCBudget, a.hostGCSet = 0, 0, false
	// hist_reset() deliberately retains fact/fei/feo/ftot/fdev: the live
	// top-flow list is published again immediately after reset. Only the
	// per-generation device display caches were cleared above, so make those
	// retained rows use dev_label()'s fallback (the device key, no IP) now.
	for i := range a.flows {
		if i < len(a.flowKeys) {
			a.flows[i].Dev = a.flowKeys[i]
		}
		a.flows[i].IP = ""
	}
	// flowKeys, flowIDs and flowAWKOrder are the Go counterparts of fdev[]
	// and the persistent BusyBox `fact` traversal order; they survive reset.
	a.lastCTIn, a.lastCTOut = 0, 0
	a.lastCTInPackets, a.lastCTOutPackets = 0, 0
	a.ctTotalIn, a.ctTotalOut = 0, 0
	a.skipBytes = 0
	a.skipByIP = make(map[string]uint64)
	a.skipIPOrder = newBusyBoxAWKArray()
	a.histApps = make(map[string]*Counts)
	a.histDevices = make(map[string]*DeviceRow)
	a.histHosts = make(map[string]*HostRow)
	a.histIn, a.histOut = 0, 0
	a.tcHistory = HistoryShaper{}
	a.tcShaperTotals = HistoryShaper{}
	a.tcHistoryShaperBase = HistoryShaper{}
	a.histHour = newHistoryAccumulatorForConfig(now, a.cfg)
	a.histDay = newHistoryAccumulatorForConfig(now, a.cfg)
	a.histRelations = newHistoryAccumulatorForConfig(now, a.cfg)
	a.liveRelations = newHistoryAccumulatorForConfig(now, a.cfg)
	a.tooltipLastPoll = 0
	a.tooltipInitialized = false
	a.hourBucketKey, a.dayBucketKey = 0, 0
	a.historyBucketKeysSet = false
	// hist_reset() clears the entity-rate ring and cumulative app/device/host
	// totals, but deliberately leaves tc_update()'s qdisc generation, cumulative
	// byte counters and rate ring intact. Only the shaper history above is reset.
	a.rateSnapshots = nil
	a.resetHostRates()
	a.rateSequence = 0
	a.rateCTRX, a.rateCTTX = 0, 0
	a.rateStaleRun, a.rateStaleGap = 0, 0
	a.rateStaleGapAt = time.Time{}
	a.rateSyncInitialized = false
	a.rateWinEffective = a.cfg.RateWin
	// have_tc is last set by tc_update(); hist_reset() does not clear it.
	a.linkAccount.resetRuntime()
	a.resetProxyPools()
	a.histStarted = now
	a.historyClockReady = now.Unix() >= 1700000000
	a.ResetPersistenceTracking()
	a.glogMessage("history and cumulative totals cleared on request (reset_history)")
}

func ReadUptime() float64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	return parseProcUptimeSeconds(string(b))
}

// parseProcUptimeSeconds mirrors trafficchart-agg's uptime(): it reads $1
// from split(line, fields, " ") and applies AWK numeric coercion (+ 0). In
// particular, Unicode whitespace is not a field separator and a nonnumeric
// first field becomes zero rather than being skipped in search of a number.
func parseProcUptimeSeconds(raw string) float64 {
	return busyBoxAWKNumericValue(awkFirstField(raw))
}

// ReadUptimeCentiseconds returns the first /proc/uptime field in exact
// centiseconds. The legacy BusyBox-AWK uptime() reads this decimal field on
// every cycle; retaining it as an integer avoids introducing nanosecond or
// floating-subtraction differences into the adaptive scheduler.
func ReadUptimeCentiseconds() (int64, bool) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	return parseProcUptimeCentiseconds(string(b))
}

func parseProcUptimeCentiseconds(raw string) (int64, bool) {
	// trafficchart-agg's uptime() uses split(line, fields, " "), which BusyBox
	// AWK treats like its default whitespace field splitting. Do not use
	// strings.Fields here: it also splits Unicode whitespace (for example
	// NBSP and NEL) that AWK keeps inside the first /proc/uptime field.
	first := awkFirstField(raw)
	if first == "" {
		return 0, false
	}
	wholeText, fractionText, hasFraction := strings.Cut(first, ".")
	whole, err := strconv.ParseInt(wholeText, 10, 64)
	if err != nil || whole < 0 || whole > (int64(^uint64(0)>>1))/100 {
		return 0, false
	}
	fraction := 0
	if hasFraction {
		if len(fractionText) > 2 {
			fractionText = fractionText[:2]
		}
		if len(fractionText) == 1 {
			fractionText += "0"
		}
		if fractionText != "" {
			fraction, err = strconv.Atoi(fractionText)
			if err != nil || fraction < 0 || fraction > 99 {
				return 0, false
			}
		}
	}
	return whole*100 + int64(fraction), true
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

// liveFlowPortText is the "port" column of a top_flows row. trafficchart-agg
// takes it from the dport=N text of the conntrack tuple, which exists only for
// protocols that carry ports (tcp, udp, udplite, sctp, dccp). Portless
// protocols (icmp, icmpv6, gre, esp, ...) leave it empty instead of "0".
func liveFlowPortText(f Flow) string {
	switch f.Protocol {
	case "tcp", "udp", "udplite", "sctp", "dccp":
		return strconv.Itoa(int(f.DstPort))
	}
	return ""
}
