package traffic

import "math"

// countRemainders preserve sub-byte values in the legacy AWK accounting path.
// The reference keeps these values as doubles and applies printf("%.0f") only
// when a JSON row is emitted. Go's public counters remain uint64, so each
// proxy adjustment stores the unrendered fraction beside the rounded value.
type countRemainders struct {
	inBytes    float64
	inPackets  float64
	outBytes   float64
	outPackets float64
}

// adjustRoundedCounter updates an integer-facing counter as though its exact
// value had remained floating point until the output boundary. The remainder
// is signed and normally stays in [-0.5, 0.5]. math.RoundToEven matches the C printf rounding used by the original AWK's
// %.0f formatter for positive traffic counters.
func adjustRoundedCounter(counter *uint64, remainder *float64, delta float64) {
	if counter == nil || remainder == nil || delta == 0 || math.IsNaN(delta) {
		return
	}
	exact := float64(*counter) + *remainder + delta
	if exact <= 0 {
		*counter = 0
		*remainder = 0
		return
	}
	rounded := math.RoundToEven(exact)
	if rounded >= float64(^uint64(0)) {
		*counter = ^uint64(0)
		*remainder = 0
		return
	}
	*counter = uint64(rounded)
	*remainder = exact - rounded
}

func adjustCountsBytes(c *Counts, inbound bool, delta float64) {
	if c == nil {
		return
	}
	if inbound {
		adjustRoundedCounter(&c.InBytes, &c.proxyRemainders.inBytes, delta)
	} else {
		adjustRoundedCounter(&c.OutBytes, &c.proxyRemainders.outBytes, delta)
	}
}

func adjustCountsPackets(c *Counts, inbound bool, delta float64) {
	if c == nil {
		return
	}
	if inbound {
		adjustRoundedCounter(&c.InPackets, &c.proxyRemainders.inPackets, delta)
	} else {
		adjustRoundedCounter(&c.OutPackets, &c.proxyRemainders.outPackets, delta)
	}
}

func adjustHistoryRelatedBytes(item *historyRelated, inbound bool, delta float64) {
	if item == nil {
		return
	}
	if inbound {
		adjustRoundedCounter(&item.InBytes, &item.InRemainder, delta)
	} else {
		adjustRoundedCounter(&item.OutBytes, &item.OutRemainder, delta)
	}
}

func adjustRateCounter(counter *rateCounters, inbound bool, delta float64) {
	if counter == nil {
		return
	}
	if inbound {
		adjustRoundedCounter(&counter.in, &counter.inRemainder, delta)
	} else {
		adjustRoundedCounter(&counter.out, &counter.outRemainder, delta)
	}
}

// exactCount returns the pre-printf value represented by an integer-facing
// counter and its signed rounding remainder. The AWK reference keeps this
// value as a double until a JSON field is formatted with %.0f.
func exactCount(counter uint64, remainder float64) float64 {
	return float64(counter) + remainder
}

// roundAWKCount performs the same final non-negative %.0f conversion used by
// trafficchart-agg's JSON writers (printf's default round-to-nearest-even).
func roundAWKCount(value float64) uint64 {
	if value <= 0 || math.IsNaN(value) {
		return 0
	}
	if value >= float64(^uint64(0)) {
		return ^uint64(0)
	}
	return uint64(math.RoundToEven(value))
}

// addWiFiCountDeltas preserves BusyBox awk's double-precision accumulation for
// the counters produced by wifi_pass(). The station helper already rounds each
// Station row before wifi_pass parses it, but the cumulative dib/dob/dipk/dopk
// arrays remain awk doubles until JSON emission.
func addWiFiCountDeltas(c *Counts, inBytes, outBytes, inPackets, outPackets uint64) {
	if c == nil {
		return
	}
	adjustCountsBytes(c, true, float64(inBytes))
	adjustCountsBytes(c, false, float64(outBytes))
	adjustCountsPackets(c, true, float64(inPackets))
	adjustCountsPackets(c, false, float64(outPackets))
}
