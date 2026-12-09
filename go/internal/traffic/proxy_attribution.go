package traffic

import (
	"math"
	"math/bits"
	"sort"
	"strconv"
	"strings"
	"time"
)

// proxySample is a byte/packet contribution captured on either the router WAN
// leg (app != "") or the LAN-to-router service leg (deviceKey != ""). The
// history accumulator pointers are generation tokens: delayed attribution is
// only allowed while all three destination buckets are still open, so a late
// match can never rewrite an already flushed history row.
type proxySample struct {
	at           time.Time
	poll         uint64
	app          string
	remote       string
	deviceKey    string
	deviceName   string
	deviceIP     string
	bytes        float64
	initialBytes float64
	packets      float64
	wifi         bool
	rate         float64
	shortToken   *historyAccumulator
	hourToken    *historyAccumulator
	dayToken     *historyAccumulator
}

func (a *Aggregator) classifyProxyService(f Flow) (trafficClass, bool, bool) {
	srcLAN := a.isLAN(f.Src)
	srcRouter := a.isRouter(f.Src)
	if !srcLAN || srcRouter {
		return trafficClass{}, false, false
	}

	var listener uint16
	switch {
	case a.isRouter(f.Dst):
		// Direct client -> router service.
		listener = f.DstPort
	case a.isRouter(f.ReplySrc) && f.ReplyDst == f.Src:
		// Transparent REDIRECT/DNAT: the reply tuple reveals the router-side
		// listener after translation. The AWK vflow branch only accepts this
		// form when its listener port is attribution-eligible; otherwise the
		// original flow remains ordinary LAN -> WAN traffic.
		listener = f.ReplySPort
		if !a.proxyPortAllowed(f.Protocol, listener) {
			return trafficClass{}, false, false
		}
	default:
		return trafficClass{}, false, false
	}

	// Do not call deviceIdentity() here. It mirrors dev_key(), including the
	// dseen/noteDevice insertion and IPv6 unresolved bookkeeping. The reference
	// invokes dev_key() for vflow only after observing a positive byte delta;
	// resolving the identity during classification creates a phantom device on
	// the warm-up / idle path. aggregate.go resolves it lazily in that byte-delta
	// branch instead.
	class := trafficClass{port: listener, inOriginal: false}
	return class, true, a.proxyPortAllowed(f.Protocol, listener)
}

func (a *Aggregator) proxyPortAllowed(protocol string, port uint16) bool {
	if protocol != "tcp" && protocol != "udp" || port == 0 {
		return false
	}
	if len(a.cfg.AttrPorts) > 0 {
		for _, allowed := range a.cfg.AttrPorts {
			if allowed == port {
				return true
			}
		}
		return false
	}
	for _, skipped := range a.cfg.AttrSkipPorts {
		if skipped == port {
			return false
		}
	}
	return true
}

func isAttributionApplication(app string) bool {
	// The legacy AWK aggregator adds every non-empty app_name() result to the
	// router attribution pool, including generated port labels ([tcp/50000])
	// and the APP_MAX overflow bucket ((other)). Excluding those labels here
	// strands traffic on the Router row and breaks parity for unclassified or
	// high-cardinality traffic.
	return strings.TrimSpace(app) != ""
}

func (a *Aggregator) ensureLiveDevice(key, name, ip string) *DeviceRow {
	a.updateDeviceDisplay(key, name, ip)
	row := a.devices[key]
	if row == nil {
		rowName, rowIP := name, ip
		if key == "(other)" {
			rowName, rowIP = "(other)", ""
		}
		row = &DeviceRow{Name: rowName, IP: rowIP, Top: []any{}}
		a.devices[key] = row
		a.noteDevice(key)
	} else {
		if key != "(other)" {
			if name != "" {
				row.Name = name
			}
			if ip != "" {
				row.IP = ip
			}
		}
	}
	return row
}

func (a *Aggregator) accountProxyRouterFlow(app, remote string, inB, inP, outB, outP uint64, now time.Time) {
	if !a.cfg.AttrTotals || !isAttributionApplication(app) {
		return
	}
	// AWK acct() creates the per-poll rti/rto key even for zero deltas.
	// Retain it because its BusyBox walk controls insertion order in qr.
	a.noteRouterApp(app)
	if inB > 0 || inP > 0 {
		a.addProxyRouterSample(0, app, remote, inB, inP, 0, now)
	}
	if outB > 0 || outP > 0 {
		a.addProxyRouterSample(1, app, remote, outB, outP, 0, now)
	}
}

func (a *Aggregator) addProxyRouterSample(dir int, app, remote string, bytes, packets uint64, rate float64, now time.Time) {
	if dir < 0 || dir > 1 || bytes == 0 {
		return
	}
	a.proxyRouter[dir][app] = append(a.proxyRouter[dir][app], &proxySample{
		at: now, poll: a.proxyPoll, app: app,
		remote: canonicalIP(remote),
		bytes:  float64(bytes), packets: float64(packets), rate: rate,
		initialBytes: float64(bytes),
		shortToken:   a.histRelations, hourToken: a.histHour, dayToken: a.histDay,
	})
}

func (a *Aggregator) addProxyDeviceSample(dir int, class trafficClass, bytes, packets uint64, now time.Time) {
	if dir < 0 || dir > 1 || bytes == 0 || class.deviceKey == "" {
		return
	}
	a.proxyDevices[dir][class.deviceKey] = append(a.proxyDevices[dir][class.deviceKey], &proxySample{
		at: now, poll: a.proxyPoll, deviceKey: class.deviceKey,
		deviceName: class.deviceName, deviceIP: class.deviceIP,
		bytes: float64(bytes), initialBytes: float64(bytes), packets: float64(packets), wifi: a.wifiActive[class.deviceKey],
		shortToken: a.histRelations, hourToken: a.histHour, dayToken: a.histDay,
	})
}

func (a *Aggregator) resetProxyPools() {
	a.proxyPoll = 0
	a.clearAttrOrder()
	for dir := 0; dir < 2; dir++ {
		a.proxyRouter[dir] = make(map[string][]*proxySample)
		a.proxyDevices[dir] = make(map[string][]*proxySample)
	}
}

// expireProxyPools mirrors router_attribute()/attr_expire() in the AWK
// reference. ATTR_POLLS is computed once from ATTR_WIN and the startup
// INTERVAL. Each complete parse pass gets its final matching opportunity;
// only afterwards are samples with n-sample.poll >= ATTR_POLLS discarded.
// Incomplete conntrack reads do not call router_attribute() in the reference,
// so PollIncomplete deliberately does not call this method.
func (a *Aggregator) expireProxyPools() {
	polls := uint64(a.cfg.AttrPolls)
	if polls < 2 {
		polls = 2
	}
	expired := func(sample *proxySample) bool {
		return sample == nil || sample.bytes <= 0 ||
			(a.proxyPoll >= sample.poll && a.proxyPoll-sample.poll >= polls)
	}
	for dir := 0; dir < 2; dir++ {
		for app, samples := range a.proxyRouter[dir] {
			kept := samples[:0]
			for _, sample := range samples {
				if !expired(sample) {
					kept = append(kept, sample)
				}
			}
			if len(kept) == 0 {
				delete(a.proxyRouter[dir], app)
			} else {
				a.proxyRouter[dir][app] = kept
			}
		}
		for device, samples := range a.proxyDevices[dir] {
			kept := samples[:0]
			for _, sample := range samples {
				if !expired(sample) {
					kept = append(kept, sample)
				}
			}
			if len(kept) == 0 {
				delete(a.proxyDevices[dir], device)
			} else {
				a.proxyDevices[dir][device] = kept
			}
		}
	}
}

func (a *Aggregator) matchProxyAttribution(now time.Time, elapsed float64) {
	if !a.cfg.AttrTotals {
		return
	}
	a.insertAttrPoll()
	for dir := 0; dir < 2; dir++ {
		a.matchProxyDirection(dir, now, elapsed)
	}
	// The AWK reference calls attr_expire() after both directions have had
	// their final matching attempt in this poll.
	a.expireProxyPools()
	a.reconcileAttrOrder()
}

// matchProxyDirection is attr_match(dir) of trafficchart-agg. Volumes come
// from the Go sample pools, but every choice that depends on `for (k in arr)`
// order follows BusyBox: ra/vd are filled in qr/qv walk order, candidates are
// the first strictly largest unused entries of those walks, and the greedy
// pairing scans sel x vd in walk order with a strict `<`. Equal volumes and
// equal scores therefore resolve exactly as in the original.
func (a *Aggregator) matchProxyDirection(dir int, now time.Time, elapsed float64) {
	st := a.attrOrderState()
	a.syncAttrOrder()
	routerGroups := a.proxyGroups(dir, true)
	deviceGroups := a.proxyGroups(dir, false)

	ra := make(map[string]float64)
	rap := make(map[string]float64)
	raOrder := newBusyBoxAWKArray() // function-local AWK arrays start at the initial size
	var routerTotal float64
	for _, key := range st.qr.Keys() {
		if g, ok := routerGroups[key]; ok {
			v := st.qrVal[key]
			ra[g.name] += v
			rap[g.name] += st.qrpVal[key]
			raOrder.Insert(g.name)
			routerTotal += v
		}
	}
	vd := make(map[string]float64)
	vdOrder := newBusyBoxAWKArray()
	for _, key := range st.qv.Keys() {
		if g, ok := deviceGroups[key]; ok {
			vd[g.name] += st.qvVal[key]
			vdOrder.Insert(g.name)
		}
	}
	if len(ra) == 0 || len(vd) == 0 {
		return
	}

	share := a.cfg.AttrMinShare
	tolerance := a.cfg.AttrTolerance
	if len(a.cfg.AttrPorts) > 0 {
		// Explicit ports are a strong proxy signal: the original algorithm no
		// longer requires a minimum share or approximate volume equality.
		share, tolerance = 0, 1
	}
	minBytes := a.cfg.AttrMinBytes

	// Candidate applications: repeatedly take the first strictly largest
	// eligible entry in ra's walk order.
	raKeys := raOrder.Keys()
	pickedApps := make(map[string]bool)
	selOrder := newBusyBoxAWKArray()
	remaining := make(map[string]float64)
	for i := 1; a.cfg.AttrMaxApps <= 0 || i <= a.cfg.AttrMaxApps; i++ {
		pick, best := "", -1.0
		for _, key := range raKeys {
			v := ra[key]
			if pickedApps[key] || !isAttributionApplication(key) || awkLess(v, minBytes) || awkLess(v, routerTotal*share) || !(v > best) {
				continue
			}
			pick, best = key, v
		}
		if pick == "" {
			break
		}
		pickedApps[pick] = true
		selOrder.Insert(pick)
		remaining[pick] = ra[pick]
	}
	// Candidate devices: same rule over vd; the others are removed from vd.
	vdKeys := vdOrder.Keys()
	pickedDevices := make(map[string]bool)
	for i := 1; a.cfg.AttrMaxDevices <= 0 || i <= a.cfg.AttrMaxDevices; i++ {
		pick, best := "", -1.0
		for _, key := range vdKeys {
			v := vd[key]
			if pickedDevices[key] || awkLess(v, minBytes) || !(v > best) {
				continue
			}
			pick, best = key, v
		}
		if pick == "" {
			break
		}
		pickedDevices[pick] = true
	}
	for _, key := range vdKeys {
		if !pickedDevices[key] {
			vdOrder.Delete(key)
		}
	}
	selKeys := selOrder.Keys()
	deviceKeys := vdOrder.Keys()
	if len(selKeys) == 0 || len(deviceKeys) == 0 {
		return
	}

	// Greedy 1:1 pairing: always the (application, device) pair with the
	// smallest relative volume difference; each device only once. The first
	// pair in sel x vd walk order wins an exact tie.
	usedDevice := make(map[string]bool, len(deviceKeys))
	cr := make(map[string]float64) // AWK cr[]: credited per application
	cv := make(map[string]float64) // AWK cv[]: credited per device
	a.proxyDeferDrop = true
	defer func() { a.proxyDeferDrop = false }()
	for {
		best := 9.0
		bestApp, bestDevice := "", ""
		for _, app := range selKeys {
			rem := remaining[app]
			if rem <= 0 {
				continue
			}
			for _, device := range deviceKeys {
				if usedDevice[device] {
					continue
				}
				v := vd[device]
				if v <= 0 {
					continue
				}
				score := math.Abs(rem-v) / math.Max(rem, v)
				if score < best {
					best, bestApp, bestDevice = score, app, device
				}
			}
		}
		if bestApp == "" || best > tolerance {
			break
		}
		x := math.Min(remaining[bestApp], vd[bestDevice])
		if x <= 0 {
			break
		}
		var wifiX float64
		dirPrefix := strconv.Itoa(dir) + awkSubsep
		for _, qk := range st.qv.Keys() {
			if st.qvWifi[qk] && strings.HasPrefix(qk, dirPrefix) && strings.HasSuffix(qk, awkSubsep+bestDevice) {
				wifiX += st.qvVal[qk] * x / vd[bestDevice]
			}
		}
		if wifiX > x {
			wifiX = x
		}
		if wifiX < 0.5 {
			wifiX = 0
		}
		wiredX := x - wifiX
		if wiredX < 0.5 {
			wiredX = 0
		}
		wiredCreditExact := wiredX

		if a.proxyPairTrace != nil {
			a.proxyPairTrace(dir, bestApp, bestDevice, x)
		}
		a.consumeProxyPair(dir, bestApp, bestDevice, x, wiredCreditExact, now)
		remaining[bestApp] -= x
		usedDevice[bestDevice] = true
		cr[bestApp] += x
		cv[bestDevice] += x
	}
	a.proxyDeferDrop = false

	// attr_match() consumes qr/qv only after the whole pairing loop, walking
	// the pools in table order: f = 1 - cr/ra (resp. cv/vd), value *= f, and
	// the key is deleted when f <= 0 or the value drops below half a byte.
	for _, key := range st.qr.Keys() {
		g, ok := routerGroups[key]
		if !ok {
			continue
		}
		credited, ok := cr[g.name]
		if !ok {
			continue
		}
		f := 1 - credited/ra[g.name]
		st.qrVal[key] *= f
		st.qrpVal[key] *= f
		if f <= 0 || st.qrVal[key] < 0.5 {
			delete(st.qrVal, key)
			delete(st.qrpVal, key)
			st.qr.Delete(key)
		}
	}
	for _, key := range st.qv.Keys() {
		g, ok := deviceGroups[key]
		if !ok {
			continue
		}
		credited, ok := cv[g.name]
		if !ok {
			continue
		}
		f := 1 - credited/vd[g.name]
		st.qvVal[key] *= f
		if f <= 0 || st.qvVal[key] < 0.5 {
			delete(st.qvVal, key)
			delete(st.qvWifi, key)
			st.qv.Delete(key)
		}
	}
	for app := range cr {
		kept := syncSamplesToPool(a.proxyRouter[dir][app], a,
			func(s *proxySample) string { return awkAttrKey(dir, a.sampleAWKPoll(s), app) }, st.qrVal, st.qrpVal)
		if len(kept) == 0 {
			delete(a.proxyRouter[dir], app)
		} else {
			a.proxyRouter[dir][app] = kept
		}
	}
	for device := range cv {
		kept := syncSamplesToPool(a.proxyDevices[dir][device], a,
			func(s *proxySample) string { return awkAttrKey(dir, a.sampleAWKPoll(s), device) }, st.qvVal, nil)
		if len(kept) == 0 {
			delete(a.proxyDevices[dir], device)
		} else {
			a.proxyDevices[dir][device] = kept
		}
	}
}

func proxyWiredCredit(total, wifiCovered, deviceTotal float64) float64 {
	if total <= 0 || deviceTotal <= 0 {
		return 0
	}
	wifiX := wifiCovered * total / deviceTotal
	if wifiX > total {
		wifiX = total
	}
	if wifiX < 0.5 {
		wifiX = 0
	}
	wiredX := total - wifiX
	if wiredX < 0.5 {
		wiredX = 0
	}
	return wiredX
}

// roundedProxyCount is retained for proxy-specific call sites and tests;
// all legacy printf(%.0f) output now shares the AWK-compatible helper.
func roundedProxyCount(value float64) uint64 { return roundAWKCount(value) }

func (a *Aggregator) consumeProxyPair(dir int, app, device string, credit, wiredCreditExact float64, now time.Time) {
	if credit <= 0 {
		return
	}
	deviceSamples := a.proxyDevices[dir][device]
	deviceName, deviceIP := "", ""
	for _, sample := range deviceSamples {
		if sample != nil && sample.deviceKey == device {
			deviceName, deviceIP = sample.deviceName, sample.deviceIP
			break
		}
	}
	consumeProxySamples(deviceSamples, credit)
	if !a.proxyDeferDrop {
		if keptDevices := dropSubHalfByteGroups(deviceSamples); len(keptDevices) == 0 {
			delete(a.proxyDevices[dir], device)
		} else {
			a.proxyDevices[dir][device] = keptDevices
		}
	}

	appSamples := a.proxyRouter[dir][app]
	var totalBytes float64
	for _, sample := range appSamples {
		if sample != nil && sample.bytes > 0 {
			totalBytes += sample.bytes
		}
	}
	if totalBytes <= 0 {
		return
	}
	if credit > totalBytes {
		credit = totalBytes
	}
	if wiredCreditExact > credit {
		wiredCreditExact = credit
	}

	label := app
	if !a.cfg.AttrTopApps {
		label = "Proxy-Stream (via Router)"
	}
	share := credit / totalBytes
	wiredShare := 0.0
	if credit > 0 {
		wiredShare = wiredCreditExact / credit
	}
	for _, sample := range appSamples {
		if sample == nil || sample.bytes <= 0 {
			continue
		}
		// AWK calculates take = qr[k] * cr[app] / ra[app] and applies
		// the same fraction to qrp[k]. Keep those values fractional all
		// the way through the cumulative counters; rounding happens only
		// when the integer-valued JSON fields are emitted.
		take := sample.bytes * share
		packetTake := sample.packets * share
		wiredTake := take * wiredShare
		wiredPacketTake := packetTake * wiredShare
		if take > 0 {
			a.moveRouterBytesToDevice(dir, sample, device, deviceName, deviceIP, take, packetTake, wiredTake, wiredPacketTake, now, label)
		}
	}

	// router_attribute() scales every qr/qrp source-poll entry by the same
	// residual fraction and drops each entry below the half-byte threshold.
	f := 1 - share
	for _, sample := range appSamples {
		if sample == nil {
			continue
		}
		sample.bytes *= f
		sample.packets *= f
	}
	if a.proxyDeferDrop {
		return
	}
	if f <= 0 {
		delete(a.proxyRouter[dir], app)
		return
	}
	if keptApps := dropSubHalfByteGroups(appSamples); len(keptApps) == 0 {
		delete(a.proxyRouter[dir], app)
	} else {
		a.proxyRouter[dir][app] = keptApps
	}
}

func (a *Aggregator) reassignProxyRateSnapshots(sample *proxySample, device string, inbound bool, bytes float64) {
	if sample == nil || bytes <= 0 || device == "" || len(a.rateSnapshots) == 0 {
		return
	}
	for i := range a.rateSnapshots {
		snapshot := &a.rateSnapshots[i]
		if snapshot.poll < sample.poll || snapshot.poll >= a.proxyPoll {
			continue
		}
		from := snapshot.devices["router"]
		to := snapshot.devices[device]
		adjustRateCounter(&from, inbound, -bytes)
		adjustRateCounter(&to, inbound, bytes)
		snapshot.devices["router"] = from
		snapshot.devices[device] = to
	}
}

func (a *Aggregator) moveRouterBytesToDevice(dir int, sample *proxySample, device, name, ip string, bytes, packets, wiredBytes, wiredPackets float64, now time.Time, label string) {
	// Delayed matching must move the contribution in every already-recorded
	// rate snapshot from the poll where the WAN bytes were first counted.
	// Otherwise a later RATE_WIN baseline can still contain the old Router
	// counters and make previously-accounted traffic look like fresh device
	// activity. The current poll's snapshot is appended after this function,
	// so only snapshots strictly before a.proxyPoll are rewritten here.
	a.reassignProxyRateSnapshots(sample, device, dir == 0, bytes)
	if bytes <= 0 {
		return
	}
	inbound := dir == 0
	router := a.devices["router"]
	if router != nil {
		adjustCountsBytes(&router.Counts, inbound, -bytes)
		adjustCountsPackets(&router.Counts, inbound, -packets)
		adjustRateCounter(&router.wanRates, inbound, -bytes)
	}
	if sample.poll == a.proxyPoll && sample.initialBytes > 0 {
		ratePart := sample.rate * float64(bytes) / float64(sample.initialBytes)
		if router != nil {
			if inbound {
				router.InBPS = math.Max(0, router.InBPS-ratePart)
			} else {
				router.OutBPS = math.Max(0, router.OutBPS-ratePart)
			}
		}
	}

	if name == "" {
		name = device
	}
	// AWK attr_match() only transfers the device×application pair through
	// pair_xfer(). Host naming and app×destination relations remain exactly
	// as they were resolved when the router-WAN flow was accounted; the
	// matched LAN client's DNS scope must not be retroactively applied here.

	row := a.ensureLiveDevice(device, name, ip)
	// The shell dev_add() initially books these WAN bytes on Router; once
	// matching identifies the client, its WAN-only live-rate counter follows
	// the reassignment independently of wired-only cumulative totals.
	adjustRateCounter(&row.wanRates, inbound, bytes)
	adjustCountsBytes(&row.Counts, inbound, wiredBytes)
	adjustCountsPackets(&row.Counts, inbound, wiredPackets)
	if sample.poll == a.proxyPoll && sample.initialBytes > 0 {
		ratePart := sample.rate * float64(bytes) / float64(sample.initialBytes)
		if inbound {
			row.InBPS += ratePart
		} else {
			row.OutBPS += ratePart
		}
	}

	// Only samples from the currently open time buckets are matchable. Their
	// router rows can therefore be safely adjusted before serialization.
	if sample.shortToken == a.histRelations {
		moveHistoryDeviceBytes(a.histDevices, device, name, ip, inbound, bytes, packets, wiredBytes, wiredPackets)
	}
	if sample.hourToken == a.histHour {
		moveHistoryDeviceBytes(a.histHour.devices, device, name, ip, inbound, bytes, packets, wiredBytes, wiredPackets)
	}
	if sample.dayToken == a.histDay {
		moveHistoryDeviceBytes(a.histDay.devices, device, name, ip, inbound, bytes, packets, wiredBytes, wiredPackets)
	}

	if a.cfg.Tooltips {
		addDeviceAppRelation(a.liveRelations, device, label, bytes, inbound, now)
		subtractDeviceAppRelation(a.liveRelations, "router", sample.app, bytes, inbound)
		if a.cfg.HistoryDetail {
			if sample.shortToken == a.histRelations {
				addDeviceAppRelation(a.histRelations, device, label, bytes, inbound, now)
				subtractDeviceAppRelation(a.histRelations, "router", sample.app, bytes, inbound)
			}
			if sample.hourToken == a.histHour {
				addDeviceAppRelation(a.histHour, device, label, bytes, inbound, now)
				subtractDeviceAppRelation(a.histHour, "router", sample.app, bytes, inbound)
			}
			if sample.dayToken == a.histDay {
				addDeviceAppRelation(a.histDay, device, label, bytes, inbound, now)
				subtractDeviceAppRelation(a.histDay, "router", sample.app, bytes, inbound)
			}
		}
	}
	_ = now
}

func moveHistoryDeviceBytes(devices map[string]*DeviceRow, device, name, ip string, inbound bool, routerBytes, routerPackets, deviceBytes, devicePackets float64) {
	if devices == nil {
		return
	}
	r := devices["router"]
	if r != nil {
		adjustCountsBytes(&r.Counts, inbound, -routerBytes)
		adjustCountsPackets(&r.Counts, inbound, -routerPackets)
	}
	if deviceBytes <= 0 && devicePackets <= 0 {
		return
	}
	d := devices[device]
	if d == nil {
		d = &DeviceRow{Name: name, IP: ip, Top: []any{}}
		devices[device] = d
	}
	adjustCountsBytes(&d.Counts, inbound, deviceBytes)
	adjustCountsPackets(&d.Counts, inbound, devicePackets)
}

func addDeviceAppRelation(h *historyAccumulator, device, app string, bytes float64, inbound bool, now time.Time) {
	if h == nil || bytes <= 0 {
		return
	}
	items := h.deviceApps[device]
	if items == nil {
		items = make(map[string]*historyRelated)
		h.deviceApps[device] = items
	}
	key := historyKey(app)
	item := items[key]
	if item == nil {
		if float64(h.relationSize[1]) >= h.relationLimit(1) {
			h.pruneRelations(h.deviceApps, 1, now)
		}
		items = h.deviceApps[device]
		if items == nil {
			items = make(map[string]*historyRelated)
			h.deviceApps[device] = items
		}
		if float64(h.relationSize[1]) >= h.relationLimit(1) {
			return
		}
		item = &historyRelated{Slot: h.allocateRelationSlot(1), Name: app}
		items[key] = item
		h.relationSize[1]++
	}
	adjustHistoryRelatedBytes(item, inbound, bytes)
	item.Name = historySafeText(app)
	item.LastSeen = now
	item.LastSeenPoll = h.currentPoll
}

func subtractDeviceAppRelation(h *historyAccumulator, device, app string, bytes float64, inbound bool) {
	if h == nil || bytes <= 0 {
		return
	}
	item := h.deviceApps[device][historyKey(app)]
	if item == nil {
		return
	}
	adjustHistoryRelatedBytes(item, inbound, -bytes)
	if exactCount(item.InBytes, item.InRemainder)+exactCount(item.OutBytes, item.OutRemainder) <= 0 {
		delete(h.deviceApps[device], historyKey(app))
		h.relationSize[1]--
		h.releaseRelationSlot(1, item.Slot)
		if len(h.deviceApps[device]) == 0 {
			delete(h.deviceApps, device)
		}
	}
}

func consumeProxySamples(samples []*proxySample, amount float64) {
	if len(samples) == 0 || amount <= 0 {
		return
	}
	var total float64
	for _, sample := range samples {
		if sample != nil && sample.bytes > 0 {
			total += sample.bytes
		}
	}
	if total <= 0 {
		return
	}
	if amount > total {
		amount = total
	}
	f := 1 - amount/total
	for _, sample := range samples {
		if sample != nil {
			sample.bytes *= f
		}
	}
}

// proportionalShares distributes total over weights using integer largest-
// remainder apportionment. The result always sums to min(total, sum(weights)),
// and equal remainders retain input order for deterministic accounting.
func proportionalShares(total uint64, weights []uint64) []uint64 {
	shares := make([]uint64, len(weights))
	var sum uint64
	for _, weight := range weights {
		sum += weight
	}
	if sum == 0 || total == 0 {
		return shares
	}
	if total > sum {
		total = sum
	}
	type remainder struct {
		index int
		value uint64
	}
	remainders := make([]remainder, 0, len(weights))
	var assigned uint64
	for i, weight := range weights {
		if weight == 0 {
			continue
		}
		hi, lo := bits.Mul64(total, weight)
		q, r := bits.Div64(hi, lo, sum)
		shares[i] = q
		assigned += q
		remainders = append(remainders, remainder{index: i, value: r})
	}
	left := total - assigned
	sort.Slice(remainders, func(i, j int) bool {
		if remainders[i].value == remainders[j].value {
			return remainders[i].index < remainders[j].index
		}
		return remainders[i].value > remainders[j].value
	})
	for i := uint64(0); i < left && i < uint64(len(remainders)); i++ {
		shares[remainders[i].index]++
	}
	return shares
}
