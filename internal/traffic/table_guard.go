package traffic

import (
	"fmt"
	"io"
	"os"
	"os/exec"
)

// tableFullLog mirrors trafficchart-agg's tbl_full_log(): each table-full
// reason is rate-limited in poll units. Its messages use the same process-wide
// budget as every other original glog_msg() call site.
func (a *Aggregator) tableFullLog(what string) {
	if a == nil {
		return
	}
	if a.guardLogAt == nil {
		a.guardLogAt = make(map[string]uint64)
	}
	if last, ok := a.guardLogAt[what]; ok && a.pollSequence >= last && a.pollSequence-last < a.guardLogEvery {
		return
	}
	a.guardLogAt[what] = a.pollSequence
	a.guardLogMessage(fmt.Sprintf("%s table full and nothing idle to drop - new entries are skipped", what))
}

// glogMessage mirrors trafficchart-agg's process-wide glog_msg() budget and
// best-effort syslog behavior. Every migrated original call site must route
// through this method; the 50-message counter is deliberately not reset by
// hist_reset(), just like the AWK nglog global.
func (a *Aggregator) glogMessage(message string) {
	if a == nil {
		return
	}
	a.guardLogCount++
	if a.guardLogCount > 50 {
		return
	}
	message = "guard: " + message
	if a.guardLogf != nil {
		a.guardLogf("trafficchart: " + message)
		return
	}
	logAggregatorGuardMessage(message)
}

// guardLogMessage remains the narrow name used by the Wi-Fi guard path; the
// implementation is the process-wide glogMessage budget above.
func (a *Aggregator) guardLogMessage(message string) { a.glogMessage(message) }

// LogAggregationSaturation ports the original fifth-consecutive-poll
// glog_msg() call from trafficchart-agg's adaptive scheduler.
func (a *Aggregator) LogAggregationSaturation(load Load) {
	if a == nil {
		return
	}
	a.glogMessage(fmt.Sprintf("aggregation is falling behind: 5 consecutive polls at the interval ceiling (%ds) with %.0fms of work per poll (entries=%d) - the conntrack table is too big for this CPU",
		load.Interval, load.WorkMS, load.Entries))
}

func logAggregatorGuardMessage(message string) {
	cmd := exec.Command("/bin/sh", "-c", `logger -t trafficchart "$1" 2>/dev/null`, "trafficchart-agg-logger", message)
	cmd.Stdout = os.Stdout
	cmd.Stderr = io.Discard
	_ = cmd.Run()
}
