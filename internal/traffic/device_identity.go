package traffic

import (
	"net/netip"
	"sort"
)

type deviceDisplay struct {
	name string
	ip   string
}

// updateDeviceDisplay mirrors the legacy dname/dvip behavior. The AWK
// aggregator resolves a device's current display name when it emits device
// rows and destination→device tooltip entries; Go stores those labels in its
// rows, so refresh all still-open copies whenever a flow or Wi-Fi sample
// refreshes the device identity.
func (a *Aggregator) updateDeviceDisplay(key, name, ip string) {
	if a == nil || key == "" {
		return
	}
	if key == "router" {
		name, ip = "Router", ""
	}
	previous, known := a.deviceDisplay[key]
	if !known {
		if row := a.devices[key]; row != nil {
			previous = deviceDisplay{name: row.Name, ip: row.IP}
			known = true
		} else if row := a.histDevices[key]; row != nil {
			previous = deviceDisplay{name: row.Name, ip: row.IP}
			known = true
		}
	}
	// AWK keeps a previously learned dname/dvip when a later helper snapshot
	// temporarily lacks that field. A plain key is a fallback, not a reason to
	// erase a name that has already been learned.
	if name == "" || (known && name == key) ||
		(known && name == ip && previous.name != "" && previous.name != previous.ip) ||
		(known && ip == "" && name == previous.ip && previous.name != "") {
		name = previous.name
	}
	if ip == "" && known {
		ip = previous.ip
	}
	if name == "" {
		name = key
	}
	name = historySafeText(name)
	if old, ok := a.deviceDisplay[key]; ok && old.name == name && old.ip == ip {
		return
	}
	if a.deviceDisplay == nil {
		a.deviceDisplay = make(map[string]deviceDisplay)
	}
	a.deviceDisplay[key] = deviceDisplay{name: name, ip: ip}

	for _, rows := range []map[string]*DeviceRow{a.devices, a.histDevices} {
		if row := rows[key]; row != nil {
			if key != "(other)" {
				row.Name, row.IP = name, ip
			}
		}
	}
	for _, h := range []*historyAccumulator{a.histHour, a.histDay} {
		if h != nil {
			if row := h.devices[key]; row != nil {
				if key != "(other)" {
					row.Name, row.IP = name, ip
				}
			}
		}
	}
	relationKey := historyKey(key)
	for _, h := range []*historyAccumulator{a.liveRelations, a.histRelations, a.histHour, a.histDay} {
		if h == nil {
			continue
		}
		for _, devices := range h.hostDevices {
			if relation := devices[relationKey]; relation != nil {
				relation.Label = name
			}
		}
	}
	if a.lbl != nil {
		for _, pending := range a.lbl.pending {
			if pending != nil && pending.class.deviceKey == key {
				pending.class.deviceName = name
				pending.class.deviceIP = ip
			}
		}
	}
	for dir := range a.proxyDevices {
		for _, samples := range a.proxyDevices[dir] {
			for _, sample := range samples {
				if sample != nil && sample.deviceKey == key {
					sample.deviceName = name
					sample.deviceIP = ip
				}
			}
		}
	}
	for i, flowKey := range a.flowKeys {
		if flowKey == key && i < len(a.flows) {
			a.flows[i].Dev, a.flows[i].IP = name, ip
		}
	}
}

// reconcileResolvedDevices folds IP-keyed devices into their stable MAC key
// after the host inventory learns a neighbour/lease mapping. The original
// aggregator performs this after refresh_hosts(); only in-memory rows and
// still-open history buckets are rewritten, never already-persisted buckets.
func (a *Aggregator) reconcileResolvedDevices() int {
	if len(a.devices) == 0 {
		return 0
	}
	// reconcile_v6_devices() collects its merge list with `for (k in dseen)`,
	// so the merges (and the dseen insertions they cause) follow the BusyBox
	// hash-walk order, not a sorted order. Keys unknown to the walk (fixtures
	// that fill a.devices directly) are appended in sorted order.
	a.syncAWKOrders()
	keys := make([]string, 0, len(a.devices))
	for _, key := range a.deviceAWKOrder.Keys() {
		if key != "router" && key != "(other)" && a.devices[key] != nil {
			keys = append(keys, key)
		}
	}
	// An own router address is folded into "Router": the original calls
	// router_key() once, after the scan and before the first dev_merge().
	for _, key := range keys {
		if ip, err := netip.ParseAddr(key); err == nil && a.isRouter(ip) {
			a.noteDevice("router")
			break
		}
	}
	merged := 0
	for _, old := range keys {
		if a.devices[old] == nil {
			continue
		}
		ip, err := netip.ParseAddr(old)
		if err != nil {
			continue // MAC keys are already stable.
		}
		newKey := ""
		if a.isRouter(ip) {
			newKey = "router"
		} else {
			newKey = normalizeMAC(a.macOf(hostIdentityAddrKey(ip)))
		}
		if newKey == "" || newKey == old {
			continue
		}
		name := newKey
		if newKey == "router" {
			name = "Router"
		} else if a.macName[newKey] != "" {
			name = a.macName[newKey]
		} else {
			// The AWK dev_merge() preserves an already learned dname on the
			// destination MAC, otherwise copies the temporary IP row's dname.
			if cached, ok := a.deviceDisplay[newKey]; ok && cached.name != "" && cached.name != newKey {
				name = cached.name
			} else if row := a.devices[newKey]; row != nil && row.Name != "" && row.Name != newKey {
				name = row.Name
			} else if row := a.devices[old]; row != nil && row.Name != "" && row.Name != old {
				name = row.Name
			} else if a.macIPv4[newKey] != "" {
				name = a.macIPv4[newKey]
			}
		}
		ipDisplay := ""
		if newKey != "router" {
			ipDisplay = a.macIPv4[newKey]
			if ipDisplay == "" {
				if row := a.devices[old]; row != nil {
					ipDisplay = row.IP
				}
				if ipDisplay == "" {
					if row := a.devices[newKey]; row != nil {
						ipDisplay = row.IP
					}
				}
			}
		}
		a.mergeDeviceIdentity(old, newKey, name, ipDisplay)
		merged++
	}
	return merged
}

func (a *Aggregator) mergeDeviceIdentity(oldKey, newKey, name, ip string) {
	if oldKey == "" || newKey == "" || oldKey == newKey {
		return
	}
	// dev_merge(): `if (!(new in dseen)) dseen[new] = 1` ... `delete dseen[old]`.
	a.syncAWKOrders()
	if a.deviceAWKOrder.Contains(oldKey) {
		a.noteDevice(newKey)
		a.deviceAWKOrder.Delete(oldKey)
	}
	mergeDeviceRows(a.devices, oldKey, newKey, name, ip)
	mergeDeviceRows(a.histDevices, oldKey, newKey, name, ip)
	for _, h := range []*historyAccumulator{a.histHour, a.histDay} {
		if h != nil {
			mergeDeviceRows(h.devices, oldKey, newKey, name, ip)
		}
	}

	// Rate snapshots are cumulative baselines. Re-keying every retained sample
	// prevents the MAC row's rate from dropping to zero at identity discovery.
	for i := range a.rateSnapshots {
		rows := a.rateSnapshots[i].devices
		if rows == nil {
			continue
		}
		old, exists := rows[oldKey]
		if !exists {
			continue
		}
		current := rows[newKey]
		adjustRateCounter(&current, true, exactCount(old.in, old.inRemainder))
		adjustRateCounter(&current, false, exactCount(old.out, old.outRemainder))
		rows[newKey] = current
		delete(rows, oldKey)
	}

	for _, h := range []*historyAccumulator{a.liveRelations, a.histRelations, a.histHour, a.histDay} {
		mergeDeviceRelations(h, oldKey, newKey, name)
	}

	// Current top-flow rows carry a parallel key slice used by live tooltip
	// assembly. Keep both the identity and its display fields in sync.
	for i, key := range a.flowKeys {
		if key == oldKey {
			a.flowKeys[i] = newKey
			if i < len(a.flows) {
				a.flows[i].Dev = name
				a.flows[i].IP = ip
			}
		}
	}

	// A delayed Netify/DNS label can still be pending for a flow whose device
	// was first keyed by its temporary address.
	if a.lbl != nil {
		for _, pending := range a.lbl.pending {
			if pending != nil && pending.class.deviceKey == oldKey {
				pending.class.deviceKey = newKey
				pending.class.deviceName = name
				pending.class.deviceIP = ip
			}
		}
	}

	// Proxy pairing samples are short-lived but may span the host-inventory
	// refresh. Move and re-key them rather than letting a delayed attribution
	// recreate a second device under the temporary IP.
	if a.deviceDisplay == nil {
		a.deviceDisplay = make(map[string]deviceDisplay)
	}
	delete(a.deviceDisplay, oldKey)
	a.updateDeviceDisplay(newKey, name, ip)

	for dir := range a.proxyDevices {
		oldSamples := a.proxyDevices[dir][oldKey]
		if len(oldSamples) == 0 {
			continue
		}
		for _, sample := range oldSamples {
			if sample != nil {
				sample.deviceKey = newKey
				sample.deviceName = name
				sample.deviceIP = ip
			}
		}
		combined := append(a.proxyDevices[dir][newKey], oldSamples...)
		for _, sample := range combined {
			if sample != nil {
				sample.deviceKey = newKey
				sample.deviceName = name
				sample.deviceIP = ip
			}
		}
		sort.SliceStable(combined, func(i, j int) bool {
			if combined[i] == nil {
				return false
			}
			if combined[j] == nil {
				return true
			}
			if !combined[i].at.Equal(combined[j].at) {
				return combined[i].at.Before(combined[j].at)
			}
			if combined[i].poll != combined[j].poll {
				return combined[i].poll < combined[j].poll
			}
			return false // stable order preserves original poll-pool insertion order
		})
		a.proxyDevices[dir][newKey] = combined
		delete(a.proxyDevices[dir], oldKey)
	}

	a.glogMessage("merged temporarily IP-keyed device " + oldKey + " into " + newKey + " after address resolution")
}

func mergeDeviceRows(rows map[string]*DeviceRow, oldKey, newKey, name, ip string) {
	if rows == nil {
		return
	}
	src := rows[oldKey]
	if src == nil {
		return
	}
	dst := rows[newKey]
	if dst == nil {
		dst = &DeviceRow{Top: []any{}}
		rows[newKey] = dst
	}
	mergeCounts(&dst.Counts, &src.Counts)
	adjustRateCounter(&dst.wanRates, true, exactCount(src.wanRates.in, src.wanRates.inRemainder))
	adjustRateCounter(&dst.wanRates, false, exactCount(src.wanRates.out, src.wanRates.outRemainder))
	dst.ViaIn += src.ViaIn
	dst.ViaOut += src.ViaOut
	dst.Count += src.Count
	dst.Warn = dst.Warn || src.Warn
	if name != "" {
		dst.Name = name
	} else if dst.Name == "" {
		dst.Name = src.Name
	}
	if ip != "" {
		dst.IP = ip
	} else if dst.IP == "" {
		dst.IP = src.IP
	}
	delete(rows, oldKey)
}

func mergeDeviceRelations(h *historyAccumulator, oldKey, newKey, name string) {
	if h == nil {
		return
	}
	// pair_xfer state is scanned by numeric pair slot in dev_merge(). Preserve
	// that order when collapsing duplicate device×application pairs so pfree
	// receives slots in the same LIFO order as the AWK implementation.
	if src := h.deviceApps[oldKey]; src != nil {
		type pairOp struct {
			app  string
			item *historyRelated
		}
		ops := make([]pairOp, 0, len(src))
		for app, item := range src {
			if item != nil {
				ops = append(ops, pairOp{app: app, item: item})
			}
		}
		sort.Slice(ops, func(i, j int) bool {
			if ops[i].item.Slot != ops[j].item.Slot {
				return ops[i].item.Slot < ops[j].item.Slot
			}
			return ops[i].app < ops[j].app
		})
		dst := h.deviceApps[newKey]
		if dst == nil {
			h.deviceApps[newKey] = src
		} else {
			for _, op := range ops {
				if current := dst[op.app]; current != nil {
					mergeHistoryRelated(current, op.item)
					h.relationSize[1]--
					h.releaseRelationSlot(1, op.item.Slot)
				} else {
					dst[op.app] = op.item
				}
			}
		}
		delete(h.deviceApps, oldKey)
	}

	// mx slots are scanned in ascending global slot order. Only relations whose
	// device key is oldKey participate; unrelated destinations remain intact.
	type matrixOp struct {
		owner string
		item  *historyRelated
	}
	ops := make([]matrixOp, 0)
	for owner, devices := range h.hostDevices {
		if item := devices[oldKey]; item != nil {
			ops = append(ops, matrixOp{owner: owner, item: item})
		}
	}
	sort.Slice(ops, func(i, j int) bool {
		if ops[i].item.Slot != ops[j].item.Slot {
			return ops[i].item.Slot < ops[j].item.Slot
		}
		return ops[i].owner < ops[j].owner
	})
	for _, op := range ops {
		devices := h.hostDevices[op.owner]
		if devices == nil || devices[oldKey] != op.item {
			continue
		}
		if current := devices[newKey]; current != nil {
			mergeHistoryRelated(current, op.item)
			h.relationSize[2]--
			h.releaseRelationSlot(2, op.item.Slot)
		} else {
			devices[newKey] = op.item
		}
		delete(devices, oldKey)
		if len(devices) == 0 {
			delete(h.hostDevices, op.owner)
			continue
		}
		if devices[newKey] != nil {
			devices[newKey].Name = historySafeText(newKey)
			if name != "" {
				devices[newKey].Label = historySafeText(name)
			}
		}
	}
}
