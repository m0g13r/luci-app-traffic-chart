package traffic

import "sort"

// liveRowKeepKeys mirrors the original row_keep(): keep the highest current
// rate rows and the highest cumulative-volume rows. History and the in-memory
// counters are not modified; only the live JSON view is compacted.
func liveRowKeepKeys[T any](rows map[string]T, limit int, rate func(T) float64, volume func(T) float64, keyOrder ...[]string) map[string]bool {
	keep := make(map[string]bool, len(rows))
	if limit <= 0 || len(rows) <= limit+5 {
		for key := range rows {
			keep[key] = true
		}
		return keep
	}
	type score struct {
		key   string
		score float64
	}
	rateRows := make([]score, 0, len(rows))
	volumeRows := make([]score, 0, len(rows))
	for key, row := range rows {
		rs := rate(row)
		if rs > 0 {
			rateRows = append(rateRows, score{key: key, score: rs})
		}
		volumeRows = append(volumeRows, score{key: key, score: float64(volume(row))})
	}
	orderRank := make(map[string]int)
	if len(keyOrder) > 0 {
		for i, key := range keyOrder[0] {
			orderRank[key] = i
		}
	}
	order := func(items []score) {
		sort.Slice(items, func(i, j int) bool {
			if items[i].score == items[j].score {
				if len(orderRank) > 0 {
					ri, iok := orderRank[items[i].key]
					rj, jok := orderRank[items[j].key]
					if iok != jok {
						return iok
					}
					if iok && ri != rj {
						return ri < rj
					}
				}
				return items[i].key < items[j].key
			}
			return items[i].score > items[j].score
		})
	}
	order(rateRows)
	order(volumeRows)
	for i := 0; i < len(rateRows) && i < limit; i++ {
		keep[rateRows[i].key] = true
	}
	for i := 0; i < len(volumeRows) && i < limit; i++ {
		keep[volumeRows[i].key] = true
	}
	if _, exists := rows["router"]; exists {
		keep["router"] = true
	}
	return keep
}

func foldLiveDevices(rows map[string]*DeviceRow, limit int, keyOrder ...[]string) map[string]*DeviceRow {
	if limit <= 0 || len(rows) <= limit+5 {
		return rows
	}
	keep := liveRowKeepKeys(rows, limit,
		func(row *DeviceRow) float64 { return row.InBPS + row.OutBPS },
		func(row *DeviceRow) float64 {
			return exactCount(row.InBytes, row.proxyRemainders.inBytes) + exactCount(row.OutBytes, row.proxyRemainders.outBytes)
		}, keyOrder...)

	out := make(map[string]*DeviceRow, len(keep)+1)
	var other *DeviceRow
	folded := 0
	for key, row := range rows {
		if key != "(other)" && keep[key] {
			copy := *row
			out[key] = &copy
			continue
		}
		if other == nil {
			other = &DeviceRow{Name: "(other)", IP: "", Top: []any{}}
		}
		folded++
		mergeCounts(&other.Counts, &row.Counts)
		other.Warn = other.Warn || row.Warn
		other.ViaIn += row.ViaIn
		other.ViaOut += row.ViaOut
	}
	if other != nil && folded > 0 {
		other.Count = folded
		out["(other)"] = other
	}
	return out
}

func foldLiveHosts(rows map[string]*HostRow, limit int, keyOrder ...[]string) map[string]*HostRow {
	if limit <= 0 || len(rows) <= limit+5 {
		return rows
	}
	keep := liveRowKeepKeys(rows, limit,
		func(row *HostRow) float64 { return row.InBPS + row.OutBPS },
		func(row *HostRow) float64 {
			return exactCount(row.InBytes, row.proxyRemainders.inBytes) + exactCount(row.OutBytes, row.proxyRemainders.outBytes)
		}, keyOrder...)
	out := make(map[string]*HostRow, len(keep)+1)
	var other *HostRow
	folded := 0
	for key, row := range rows {
		if key != "(other)" && keep[key] {
			copy := *row
			out[key] = &copy
			continue
		}
		if other == nil {
			other = &HostRow{}
		}
		folded++
		mergeCounts(&other.Counts, &row.Counts)
		other.Warn = other.Warn || row.Warn
	}
	if other != nil && folded > 0 {
		other.Count = folded
		out["(other)"] = other
	}
	return out
}

func mergeCounts(dst *Counts, src *Counts) {
	if dst == nil || src == nil {
		return
	}
	adjustCountsBytes(dst, true, float64(src.InBytes)+src.proxyRemainders.inBytes)
	adjustCountsPackets(dst, true, float64(src.InPackets)+src.proxyRemainders.inPackets)
	adjustCountsBytes(dst, false, float64(src.OutBytes)+src.proxyRemainders.outBytes)
	adjustCountsPackets(dst, false, float64(src.OutPackets)+src.proxyRemainders.outPackets)
	dst.InBPS += src.InBPS
	dst.OutBPS += src.OutBPS
}
