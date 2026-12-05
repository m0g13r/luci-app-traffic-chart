package traffic

// IPv6-Geraeteidentitaet wie im awk-Original: Adress->MAC-Gedaechtnis (amac,
// 7 Tage), Interface-ID->MAC (iid, 3 Tage, mehrdeutige IDs gesperrt) und die
// Liste unaufgeloester IPv6-Adressen (unresolved_v6), die der Hosts-Helper
// aktiv per Ping/NDP neu aufloest.

import (
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	amacKeep      = 7 * 24 * time.Hour
	amacMax       = 8192
	iidKeep       = 3 * 24 * time.Hour
	iidMax        = 4096
	v6RetryWindow = 20 * time.Second
	v6FirstWindow = 120 * time.Second
)

type v6Identity struct {
	amac       map[string]string
	amacT      map[string]time.Time
	iidMAC     map[string]string
	iidT       map[string]time.Time
	iidAmb     map[string]time.Time
	seen       map[string]uint64 // AWK v6seen: poll generation, not elapsed wall time
	first      map[string]time.Time
	stalePolls uint64 // fixed at startup: int(60 / INTERVAL + 0.5), minimum 2
}

func (a *Aggregator) v6id() *v6Identity {
	if a.v6 == nil {
		a.v6 = &v6Identity{
			amac: map[string]string{}, amacT: map[string]time.Time{},
			iidMAC: map[string]string{}, iidT: map[string]time.Time{}, iidAmb: map[string]time.Time{},
			seen: map[string]uint64{}, first: map[string]time.Time{},
			stalePolls: v6StalePollCount(a.cfg.Interval),
		}
	}
	return a.v6
}

// iidOf: Interface-ID (unteres /64) einer expandierten IPv6-Adresse; "" fuer
// niedrige, von Hand vergebene IDs (::1, ::53 ...).
func iidOf(key string) string {
	if len(key) != 39 || key[19] != ':' {
		return ""
	}
	if key[20:34] == "0000:0000:0000" {
		return ""
	}
	return key[20:]
}

// macOf entspricht mac_of(): Nachbartabelle, Adressgedaechtnis, Interface-ID.
func (a *Aggregator) macOf(key string) string {
	if m := a.ipMAC[key]; m != "" {
		return m
	}
	v := a.v6id()
	if m := v.amac[key]; m != "" {
		return m
	}
	if iid := iidOf(key); iid != "" {
		return v.iidMAC[iid]
	}
	return ""
}

// learnV6Identity wird nach jedem erfolgreichen Hosts-Refresh aufgerufen
// (iid_learn + amac_learn).
func (a *Aggregator) learnV6Identity(now time.Time) {
	v := a.v6id()
	for k, t := range v.iidT {
		if now.Sub(t) > iidKeep {
			delete(v.iidMAC, k)
			delete(v.iidT, k)
		}
	}
	for k, until := range v.iidAmb {
		if !until.After(now) {
			delete(v.iidAmb, k)
		}
	}
	keys := make([]string, 0, len(a.ipMAC))
	for k := range a.ipMAC {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		m := a.ipMAC[k]
		iid := iidOf(k)
		if iid == "" {
			continue
		}
		if _, amb := v.iidAmb[iid]; amb {
			continue
		}
		if old, ok := v.iidMAC[iid]; ok && old != m {
			delete(v.iidMAC, iid)
			delete(v.iidT, iid)
			v.iidAmb[iid] = now.Add(iidKeep)
			continue
		} else if !ok && len(v.iidMAC) >= iidMax {
			continue
		}
		v.iidMAC[iid] = m
		v.iidT[iid] = now
	}
	for _, k := range keys {
		if !strings.Contains(k, ":") {
			continue
		}
		if _, ok := v.amac[k]; !ok && len(v.amac) >= amacMax {
			continue
		}
		v.amac[k] = a.ipMAC[k]
		v.amacT[k] = now
	}
	for k, t := range v.amacT {
		if now.Sub(t) > amacKeep {
			delete(v.amac, k)
			delete(v.amacT, k)
		}
	}
}

// v6StalePollCount mirrors the one-time AWK startup assignment:
// V6_STALE_POLLS = int(60 / INTERVAL + 0.5), with a floor of two.
// It deliberately uses the startup interval even when adaptive polling later
// stretches the real elapsed time between polls.
func v6StalePollCount(interval time.Duration) uint64 {
	seconds := interval.Seconds()
	if seconds <= 0 {
		seconds = 4 // NewAggregator's default INTERVAL
	}
	polls := busyBoxAWKInt(60/seconds + 0.5)
	if polls < 2 {
		polls = 2
	}
	return uint64(polls)
}

func pollAge(current, seen uint64) uint64 {
	if current < seen {
		return 0
	}
	return current - seen
}

// noteUnresolvedV6 merkt eine IPv6-Adresse ohne bekannte MAC (dev_key).
// AWK records n (the outer polling generation), not a wall-clock timestamp.
func (a *Aggregator) noteUnresolvedV6(ip netip.Addr, now time.Time) {
	if !ip.Is6() {
		return
	}
	k := hostIdentityAddrKey(ip)
	v := a.v6id()
	v.seen[k] = a.awkPoll
	if _, ok := v.first[k]; !ok {
		v.first[k] = now
	}
}

func (a *Aggregator) v6UnresolvedNew(now time.Time, poll uint64) bool {
	v := a.v6id()
	for k, seen := range v.seen {
		// v6_unresolved_new() in AWK deliberately checks only hmac and
		// amac. An IID-only inference (iidmac) is not enough to suppress
		// an active re-resolution attempt.
		if a.ipMAC[k] != "" || v.amac[k] != "" {
			continue
		}
		if f, ok := v.first[k]; ok && now.Sub(f) <= v6FirstWindow && pollAge(poll, seen) <= v.stalePolls {
			return true
		}
	}
	return false
}

// writeUnresolvedV6 schreibt OUT_DIR/unresolved_v6 fuer den Hosts-Helper.
func (a *Aggregator) writeUnresolvedV6(now time.Time, poll uint64) {
	v := a.v6id()
	var lines []string
	for k, seen := range v.seen {
		// Match write_unresolved(): AWK removes only addresses now present
		// in hmac or amac; iidmac is a separate inference layer.
		if pollAge(poll, seen) > v.stalePolls || a.ipMAC[k] != "" || v.amac[k] != "" {
			delete(v.seen, k)
			delete(v.first, k)
			continue
		}
		lines = append(lines, k)
	}
	sort.Strings(lines)
	path := filepath.Join(a.cfg.OutputDir, "unresolved_v6")
	if len(lines) == 0 {
		_ = os.Remove(path)
		return
	}
	_ = atomicWrite(path, []byte(strings.Join(lines, "\n")+"\n"), 0600)
}
