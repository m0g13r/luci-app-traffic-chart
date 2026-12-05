package traffic

import (
	"sort"
	"strconv"
)

// awkSubsep is AWK's default SUBSEP. The qr/qv pool keys of trafficchart-agg
// are `dir SUBSEP n SUBSEP name`; BusyBox hashes the whole string, so the
// exact key text decides the for-in walk order that resolves equal volumes.
const awkSubsep = "\x1c"

func awkAttrKey(dir int, n uint64, name string) string {
	return strconv.Itoa(dir) + awkSubsep + strconv.FormatUint(n, 10) + awkSubsep + name
}

// attrOrderState mirrors the BusyBox hash tables that decide tie-breaks in
// router_attribute()/attr_match(). Only key order is modelled here; all byte
// values stay in the proxySample pools.
//
//	rt  rti/rto  per-poll router applications, cleared at the start of parse_pass()
//	vd  vdl/vul  per-poll LAN->router devices, cleared at the start of parse_pass()
//	qr  qr/qrp   persistent `dir SUBSEP n SUBSEP app` pool keys
//	qv  qv       persistent `dir SUBSEP n SUBSEP device` pool keys
//
// qrVal/qvVal hold the pool values with the exact float operations of the AWK
// code (merged per key, `qr[k] *= 1 - cr/ra`). Exact ties between two apps or
// devices depend on the last bit, so decisions use these values; the proxy
// samples only carry the per-flow metadata and are re-synchronised to them.
type attrOrderState struct {
	rt, vd, qr, qv *busyboxAWKArray
	qrVal, qvVal   map[string]float64
	qrpVal         map[string]float64
	qvWifi         map[string]bool
}

func (a *Aggregator) attrOrderState() *attrOrderState {
	if a.attrOrder == nil {
		a.attrOrder = &attrOrderState{
			rt: newBusyBoxAWKArray(), vd: newBusyBoxAWKArray(),
			qr: newBusyBoxAWKArray(), qv: newBusyBoxAWKArray(),
			qrVal: make(map[string]float64), qvVal: make(map[string]float64),
			qrpVal: make(map[string]float64), qvWifi: make(map[string]bool),
		}
	}
	return a.attrOrder
}

// beginAttrPoll mirrors `split("", rti); ... split("", vul)` at the top of
// parse_pass(). BusyBox keeps the grown bucket array of a cleared table.
func (a *Aggregator) beginAttrPoll() {
	st := a.attrOrderState()
	st.rt.Clear()
	st.vd.Clear()
}

// clearAttrOrder mirrors the hist_reset() clearing of qr/qrp/qv/qvwifi and of
// the per-poll arrays. The AWK poll counter n is deliberately not reset.
func (a *Aggregator) clearAttrOrder() {
	st := a.attrOrderState()
	st.rt.Clear()
	st.vd.Clear()
	st.qr.Clear()
	st.qv.Clear()
	st.qrVal = make(map[string]float64)
	st.qvVal = make(map[string]float64)
	st.qrpVal = make(map[string]float64)
	st.qvWifi = make(map[string]bool)
}

// noteRouterApp mirrors `rti[a] += d2; rto[a] += d1` in acct() for a flow
// accounted on the router. The AWK arrays receive the key even for zero deltas.
func (a *Aggregator) noteRouterApp(app string) {
	if app == "" {
		return
	}
	a.attrOrderState().rt.Insert(app)
}

// noteProxyDevice mirrors `vdl[dk] += d2; vul[dk] += d1` for an eligible
// LAN->router flow with a positive byte delta.
func (a *Aggregator) noteProxyDevice(device string) {
	if device == "" {
		return
	}
	a.attrOrderState().vd.Insert(device)
}

// sampleAWKPoll returns the AWK poll counter n under which a sample was pooled.
func (a *Aggregator) sampleAWKPoll(s *proxySample) uint64 { return s.poll + a.awkPollOffset }

type attrGroup struct {
	name    string
	bytes   float64
	packets float64
	wifi    bool
}

// proxyGroups merges the Go samples of one direction into AWK's qr (router)
// or qv (device) keys: one value per `dir SUBSEP n SUBSEP name`.
func (a *Aggregator) proxyGroups(dir int, router bool) map[string]attrGroup {
	pool := a.proxyDevices[dir]
	if router {
		pool = a.proxyRouter[dir]
	}
	groups := make(map[string]attrGroup)
	for name, samples := range pool {
		for _, s := range samples {
			if s == nil || s.bytes <= 0 {
				continue
			}
			key := awkAttrKey(dir, a.sampleAWKPoll(s), name)
			g := groups[key]
			g.name = name
			g.bytes += s.bytes
			g.packets += s.packets
			if s.wifi {
				g.wifi = true
			}
			groups[key] = g
		}
	}
	return groups
}

// syncAttrOrder makes the order tables cover every live pool key. Production
// inserts keys in router_attribute() order; this only imports keys created by
// fixtures that fill the pools directly, in sorted order for determinism.
func (a *Aggregator) syncAttrOrder() {
	st := a.attrOrderState()
	for _, spec := range []struct {
		table  *busyboxAWKArray
		values map[string]float64
		router bool
	}{{st.qr, st.qrVal, true}, {st.qv, st.qvVal, false}} {
		var missing []string
		groups := make(map[string]attrGroup)
		for dir := 0; dir < 2; dir++ {
			for key, g := range a.proxyGroups(dir, spec.router) {
				groups[key] = g
				if !spec.table.Contains(key) {
					missing = append(missing, key)
				}
			}
		}
		sort.Strings(missing)
		for _, key := range missing {
			spec.table.Insert(key)
		}
		for key, g := range groups {
			if _, ok := spec.values[key]; !ok {
				spec.values[key] = g.bytes
			}
			if spec.router {
				if _, ok := st.qrpVal[key]; !ok {
					st.qrpVal[key] = g.packets
				}
			} else {
				if _, ok := st.qvWifi[key]; !ok {
					st.qvWifi[key] = g.wifi
				}
			}
		}
	}
}

// insertAttrPoll mirrors the four insertion loops at the top of
// router_attribute(): the per-poll rti/rto and vdl/vul tables are walked in
// BusyBox order and positive volumes create this poll's qr/qv keys.
func (a *Aggregator) insertAttrPoll() {
	st := a.attrOrderState()
	current := a.proxyPoll + a.awkPollOffset
	for dir := 0; dir < 2; dir++ {
		routers := a.proxyGroups(dir, true)
		for _, app := range st.rt.Keys() {
			key := awkAttrKey(dir, current, app)
			if g, ok := routers[key]; ok && g.bytes > 0 {
				st.qr.Insert(key)
				st.qrVal[key] += g.bytes    // qr[dir, n, a] += rti[a]
				st.qrpVal[key] += g.packets // qrp[dir, n, a] += rtip[a]
			}
		}
		devices := a.proxyGroups(dir, false)
		for _, device := range st.vd.Keys() {
			key := awkAttrKey(dir, current, device)
			if g, ok := devices[key]; ok && g.bytes > 0 {
				st.qv.Insert(key)
				st.qvVal[key] += g.bytes                        // qv[dir, n, d] += vdl[d]
				st.qvWifi[key] = g.wifi || a.wifiActive[device] // qvwifi[dir, n, d] = (d in wifi_cur)
			}
		}
	}
	a.syncAttrOrder()
}

// reconcileAttrOrder deletes order keys whose pool entry is gone: consumed
// below the half-byte threshold in attr_match() or expired by attr_expire().
func (a *Aggregator) reconcileAttrOrder() {
	st := a.attrOrderState()
	for _, spec := range []struct {
		table  *busyboxAWKArray
		values map[string]float64
		router bool
	}{{st.qr, st.qrVal, true}, {st.qv, st.qvVal, false}} {
		live := make(map[string]struct{})
		for dir := 0; dir < 2; dir++ {
			for key := range a.proxyGroups(dir, spec.router) {
				live[key] = struct{}{}
			}
		}
		for _, key := range spec.table.Keys() {
			if _, ok := live[key]; !ok {
				spec.table.Delete(key)
			}
		}
		for key := range spec.values {
			if _, ok := live[key]; !ok {
				delete(spec.values, key)
				if spec.router {
					delete(st.qrpVal, key)
				} else {
					delete(st.qvWifi, key)
				}
			}
		}
	}
}

// syncSamplesToPool rescales the Go samples of one pool key to the AWK value
// so that later byte movements apportion the same total. A deleted key drops
// its samples.
func syncSamplesToPool(samples []*proxySample, a *Aggregator, key func(*proxySample) string, values map[string]float64, packetValues map[string]float64) []*proxySample {
	sums := make(map[string]float64)
	pktSums := make(map[string]float64)
	for _, s := range samples {
		if s != nil {
			sums[key(s)] += s.bytes
			if packetValues != nil {
				pktSums[key(s)] += s.packets
			}
		}
	}
	kept := samples[:0]
	for _, s := range samples {
		if s == nil {
			continue
		}
		k := key(s)
		target, ok := values[k]
		if !ok {
			continue
		}
		if sum := sums[k]; sum > 0 && sum != target {
			s.bytes *= target / sum
		}
		if packetValues != nil {
			if targetPkt, okPkt := packetValues[k]; okPkt {
				if sumPkt := pktSums[k]; sumPkt > 0 && sumPkt != targetPkt {
					s.packets *= targetPkt / sumPkt
				}
			}
		}
		kept = append(kept, s)
	}
	return kept
}

// dropSubHalfByteGroups applies attr_match()'s `f <= 0 || value < 0.5` test to
// each qr/qv key, i.e. to the merged volume of one poll, not to each flow
// sample inside it.
func dropSubHalfByteGroups(samples []*proxySample) []*proxySample {
	sums := make(map[uint64]float64, len(samples))
	for _, s := range samples {
		if s != nil {
			sums[s.poll] += s.bytes
		}
	}
	kept := samples[:0]
	for _, s := range samples {
		if s != nil && sums[s.poll] >= 0.5 {
			kept = append(kept, s)
		}
	}
	return kept
}
