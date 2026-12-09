package traffic

import "sort"

// deviceTableMax mirrors the `ndev >= 256` cap in dev_key() and in the
// Wi-Fi sample loop of trafficchart-agg: once 256 distinct device keys exist,
// every further new key is booked on the shared "(other)" device.
const deviceTableMax = 256

// awkKeyOrders carries the BusyBox-awk `for (k in aseen|dseen|hseen)`
// traversal snapshots. They decide which candidate wins when two rows have
// equal scores in the original top-K selections.
type awkKeyOrders struct {
	apps    []string
	devices []string
	hosts   []string
}

// Len reports the number of live keys, i.e. AWK's element count.
func (a *busyboxAWKArray) Len() int {
	if a == nil {
		return 0
	}
	return a.count
}

// noteApp mirrors `aseen[a] = 1` (app_name()/app_add()).
func (a *Aggregator) noteApp(key string) {
	if key == "" {
		return
	}
	if a.appAWKOrder == nil {
		a.appAWKOrder = newBusyBoxAWKArray()
	}
	a.appAWKOrder.Insert(key)
}

// noteDevice mirrors `dseen[key] = 1` (dev_key(), router_key(), the Wi-Fi
// loop and dev_merge()).
func (a *Aggregator) noteDevice(key string) {
	if key == "" {
		return
	}
	if a.deviceAWKOrder == nil {
		a.deviceAWKOrder = newBusyBoxAWKArray()
	}
	a.deviceAWKOrder.Insert(key)
}

// capDeviceKey applies `if (!(key in dseen) && ndev >= 256) key = "(other)"`
// and records the (possibly redirected) key in dseen. The router key is
// created through router_key() and is never capped.
func (a *Aggregator) capDeviceKey(key string) string {
	if key == "" {
		return key
	}
	if key != "router" && !a.deviceAWKOrder.Contains(key) && a.deviceAWKOrder.Len() >= deviceTableMax {
		key = "(other)"
	}
	a.noteDevice(key)
	return key
}

// syncAWKOrders imports keys that exist in the Go tables but were seeded
// outside the production insertion points (fixtures that build the maps
// directly). Imports are sorted so the fallback is deterministic.
func (a *Aggregator) syncAWKOrders() {
	if a.appAWKOrder == nil {
		a.appAWKOrder = newBusyBoxAWKArray()
	}
	if a.deviceAWKOrder == nil {
		a.deviceAWKOrder = newBusyBoxAWKArray()
	}
	var missing []string
	for key := range a.apps {
		if !a.appAWKOrder.Contains(key) {
			missing = append(missing, key)
		}
	}
	sort.Strings(missing)
	for _, key := range missing {
		a.appAWKOrder.Insert(key)
	}
	missing = missing[:0]
	for key := range a.devices {
		if !a.deviceAWKOrder.Contains(key) {
			missing = append(missing, key)
		}
	}
	sort.Strings(missing)
	for _, key := range missing {
		a.deviceAWKOrder.Insert(key)
	}
}

// awkOrders returns the current for-in snapshots for apps, devices and hosts.
func (a *Aggregator) awkOrders() awkKeyOrders {
	a.syncAWKOrders()
	var hosts []string
	if a.hostAWKOrder != nil {
		hosts = a.hostAWKOrder.Keys()
	}
	return awkKeyOrders{apps: a.appAWKOrder.Keys(), devices: a.deviceAWKOrder.Keys(), hosts: hosts}
}
