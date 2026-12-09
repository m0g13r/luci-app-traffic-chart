package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestAcceptanceUploadedUserHistoryRoundTripAndRPC is an opt-in acceptance
// test for a real router history file. The file is intentionally not bundled
// with the source tree because it can contain private device names and hosts.
// Run with TRAFFICCHART_ACCEPTANCE_HISTORY=/path/history_1d.json.
func TestAcceptanceUploadedUserHistoryRoundTripAndRPC(t *testing.T) {
	source := os.Getenv("TRAFFICCHART_ACCEPTANCE_HISTORY")
	if source == "" {
		t.Skip("set TRAFFICCHART_ACCEPTANCE_HISTORY to run real-history acceptance")
	}
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	var original []json.RawMessage
	if err := json.Unmarshal(data, &original); err != nil {
		t.Fatalf("decode uploaded history: %v", err)
	}
	if len(original) == 0 {
		t.Fatal("uploaded history contains no buckets")
	}

	var last int64
	for i, row := range original {
		stamp := historyTimestamp(row)
		if i > 0 && stamp <= last {
			t.Fatalf("source timestamps are not strictly increasing at row %d: %d <= %d", i, stamp, last)
		}
		last = stamp
	}
	now := time.Unix(last, 0).In(time.Local)
	cutoff := historyCalendarDayStart(now).AddDate(0, 0, -(400 - 1))
	calendarKept := make([]json.RawMessage, 0, len(original))
	for _, row := range original {
		if !historyCalendarDayStart(time.Unix(historyTimestamp(row), 0)).Before(cutoff) {
			calendarKept = append(calendarKept, row)
		}
	}
	expected := append([]json.RawMessage(nil), calendarKept...)
	wantSafetyTrimmed := false
	for len(expected) > historyDayMaxBuckets || historyRowsEncodedSize(expected) > historyDayMaxBytes {
		expected = expected[1:]
		wantSafetyTrimmed = true
	}

	// Exercise the exact merge used by persistence attach. Using the source on
	// both sides also checks duplicate-timestamp resolution (runtime wins).
	outDir := t.TempDir()
	runtimePath := filepath.Join(outDir, "history_1d.json")
	merged, dropped, safetyTrimmed, err := mergeHistoryDayRowsFromCurrent(
		runtimePath, original, original, 400, now, true, historyDayMaxBuckets, historyDayMaxBytes,
	)
	if err != nil {
		t.Fatalf("calendar merge of uploaded history: %v", err)
	}
	if len(merged) != len(expected) {
		t.Fatalf("calendar merge retained %d buckets, expected %d after retention/safety limits", len(merged), len(expected))
	}
	if len(dropped) != len(original)-len(expected) {
		t.Fatalf("merge dropped %d timestamps, expected %d", len(dropped), len(original)-len(expected))
	}
	if safetyTrimmed != wantSafetyTrimmed {
		t.Fatalf("safetyTrimmed=%v, want %v", safetyTrimmed, wantSafetyTrimmed)
	}

	persistedData, err := os.ReadFile(runtimePath)
	if err != nil {
		t.Fatal(err)
	}
	var persisted []json.RawMessage
	if err := json.Unmarshal(persistedData, &persisted); err != nil {
		t.Fatalf("decode persisted history: %v", err)
	}
	if len(persisted) != len(expected) {
		t.Fatalf("persisted bucket count=%d, want %d", len(persisted), len(expected))
	}
	expectedByTime := make(map[int64]json.RawMessage, len(expected))
	for i, row := range expected {
		expectedByTime[historyTimestamp(row)] = row
		if !bytes.Equal(bytes.TrimSpace(row), bytes.TrimSpace(persisted[i])) {
			t.Fatalf("persisted bucket %d changed during merge/reload", i)
		}
	}

	// Exercise the real ubus/RPC transformation and the browser's page cursor
	// behavior separately for apps, devices and destinations.
	for _, dim := range []string{"a", "d", "h"} {
		t.Run("rpc-"+dim, func(t *testing.T) {
			var collected []json.RawMessage
			skip := 0
			for pageNo := 0; pageNo < 32; pageNo++ {
				req := rpcHistoryRequest{Tier: "1d", Dim: dim, N: json.RawMessage("800"), Skip: json.RawMessage(fmt.Sprint(skip))}
				var reply bytes.Buffer
				if err := rpcHistory(&reply, outDir, req); err != nil {
					t.Fatalf("rpc page %d: %v", pageNo, err)
				}
				var envelope struct {
					NextSkip int               `json:"nextSkip"`
					Buckets  []json.RawMessage `json:"buckets"`
				}
				if err := json.Unmarshal(reply.Bytes(), &envelope); err != nil {
					t.Fatalf("decode rpc page %d: %v: %s", pageNo, err, reply.String())
				}
				if len(envelope.Buckets) > 0 {
					collected = append(envelope.Buckets, collected...)
				}
				nextSkip := envelope.NextSkip
				if nextSkip <= skip {
					nextSkip = skip + len(envelope.Buckets)
				}
				if len(envelope.Buckets) == 0 {
					if nextSkip > skip && nextSkip < historyDayMaxBuckets+1 && len(collected) < historyDayMaxBuckets+1 {
						skip = nextSkip
						continue
					}
					break
				}
				if nextSkip > skip && nextSkip < historyDayMaxBuckets+1 && len(collected) < historyDayMaxBuckets+1 {
					skip = nextSkip
					continue
				}
				break
			}
			if len(collected) != len(expected) {
				t.Fatalf("RPC returned %d %s buckets, want %d", len(collected), dim, len(expected))
			}
			for i, row := range collected {
				stamp := historyTimestamp(row)
				want := expectedByTime[stamp]
				if len(want) == 0 {
					t.Fatalf("RPC returned unexpected timestamp %d", stamp)
				}
				if i > 0 && stamp <= historyTimestamp(collected[i-1]) {
					t.Fatalf("RPC results are not chronological at row %d", i)
				}
				var gotObj, wantObj map[string]json.RawMessage
				if err := json.Unmarshal(row, &gotObj); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(want, &wantObj); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(bytes.TrimSpace(gotObj[dim]), bytes.TrimSpace(wantObj[dim])) {
					t.Fatalf("RPC changed %s payload for timestamp %d", dim, stamp)
				}
			}
		})
	}
}
