package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestHistoryAppTopKUsesUnroundedProxyValues(t *testing.T) {
	h := &historyAccumulator{apps: make(map[string]*Counts)}
	for i := 0; i < 13; i++ {
		c := &Counts{}
		adjustCountsBytes(c, true, 0.4)
		adjustCountsBytes(c, false, 0.4)
		h.apps[formatTestKey("fraction-%02d", i)] = c
	}
	h.apps["largest"] = &Counts{InBytes: 2}

	rows := compactHistoryApps(h, false)
	if len(rows) != 13 { // 12 selected entries plus the folded (other) row.
		t.Fatalf("history app rows=%d, want 13: %#v", len(rows), rows)
	}
	if got := rows["largest"]; len(got) != 2 || got[0] != uint64(2) || got[1] != uint64(0) {
		t.Fatalf("largest row=%#v, want [2 0]", got)
	}
	// The AWK hist_topk() sums the two omitted 0.4 values before printf("%.0f").
	// The visible (other) row is therefore 1 byte in each direction, not zero.
	if got := rows["(other)"]; len(got) != 2 || got[0] != uint64(1) || got[1] != uint64(1) {
		t.Fatalf("folded row=%#v, want [1 1] from exact totals 0.8/0.8", got)
	}
	// A selected row whose separate directions both round to zero must still
	// remain present: AWK selects it using the unrounded combined total 0.8.
	if got := rows["fraction-00"]; len(got) != 2 || got[0] != uint64(0) || got[1] != uint64(0) {
		t.Fatalf("fractional selected row=%#v, want [0 0] retained", got)
	}
}

func TestHistoryDeviceTopKUsesUnroundedProxyValues(t *testing.T) {
	h := &historyAccumulator{devices: make(map[string]*DeviceRow)}
	for i := 0; i < 10; i++ {
		row := &DeviceRow{Name: formatTestKey("device-%02d", i)}
		adjustCountsBytes(&row.Counts, true, 0.4)
		adjustCountsBytes(&row.Counts, false, 0.4)
		h.devices[formatTestKey("device-%02d", i)] = row
	}
	h.devices["largest"] = &DeviceRow{Name: "largest", Counts: Counts{InBytes: 2}}

	rows := compactHistoryDevices(h, false)
	if len(rows) != 9 { // 8 selected entries plus the folded (other) row.
		t.Fatalf("history device rows=%d, want 9: %#v", len(rows), rows)
	}
	if got := rows["(other)"]; len(got) != 3 || got[0] != uint64(1) || got[1] != uint64(1) || got[2] != "(other)" {
		t.Fatalf("folded device row=%#v, want [1 1 (other)]", got)
	}
	if got := rows["device-00"]; len(got) != 3 || got[0] != uint64(0) || got[1] != uint64(0) {
		t.Fatalf("fractional selected device row=%#v, want [0 0 ...] retained", got)
	}
}

func TestHistoryRelationsRoundFractionalValuesOnlyAtJSONBoundary(t *testing.T) {
	items := map[string]*historyRelated{
		"one": {
			Name: "one", InBytes: 1, InRemainder: 0.5,
			OutBytes: 2, OutRemainder: 0.5,
		},
		"half": {
			Name: "half", InRemainder: 0.5,
		},
	}

	got := historyRelatedRows(items, false)
	if len(got) != 2 {
		t.Fatalf("history relation rows=%#v, want both positive fractional rows", got)
	}
	rows := make(map[string][]any, len(got))
	for _, raw := range got {
		row := raw.([]any)
		rows[row[0].(string)] = row
	}
	// AWK printf("%.0f") is round-to-nearest-even: 1.5 -> 2,
	// 2.5 -> 2, and 0.5 -> 0. The half-byte relation must nevertheless
	// remain present because rel_add() selected it before formatting.
	if row := rows["one"]; len(row) != 3 || row[1] != uint64(2) || row[2] != uint64(2) {
		t.Fatalf("rounded history relation=%#v, want [one 2 2]", row)
	}
	if row := rows["half"]; len(row) != 3 || row[1] != uint64(0) || row[2] != uint64(0) {
		t.Fatalf("half-byte history relation=%#v, want [half 0 0]", row)
	}

	live := liveTooltipRows(items, false)
	if len(live) != 2 {
		t.Fatalf("live tooltip rows=%#v, want both positive fractional rows", live)
	}
	liveByName := make(map[string][]any, len(live))
	for _, raw := range live {
		row := raw.([]any)
		liveByName[row[0].(string)] = row
	}
	if row := liveByName["one"]; len(row) != 3 || row[1] != uint64(2) || row[2] != uint64(2) {
		t.Fatalf("rounded live tooltip relation=%#v, want [one 2 2]", row)
	}
	if row := liveByName["half"]; len(row) != 3 || row[1] != uint64(0) || row[2] != uint64(0) {
		t.Fatalf("half-byte live tooltip relation=%#v, want [half 0 0]", row)
	}
}

func TestHistoryRelationWarningUsesExactAWKScoreBonus(t *testing.T) {
	items := map[string]*historyRelated{
		"warning": {Name: "warning ⚠", InBytes: 1},
		// rel_add() adds 1e15, it does not sort all warnings ahead of all
		// other candidates. A normal counter above the boosted score wins.
		"large": {Name: "large", InBytes: 1_000_000_000_000_010},
	}
	rows := historyRelatedRows(items, false)
	if len(rows) != 2 {
		t.Fatalf("history relation rows=%#v, want 2", rows)
	}
	if got := rows[0].([]any)[0]; got != "large" {
		t.Fatalf("first relation=%v, want large (score exceeds warning bonus)", got)
	}
}

func TestHistoryTopKAlwaysFoldsExistingOtherBucket(t *testing.T) {
	t.Run("apps", func(t *testing.T) {
		h := &historyAccumulator{apps: make(map[string]*Counts)}
		h.apps["(other)"] = &Counts{InBytes: 1000}
		for i := 0; i < 13; i++ {
			h.apps[fmt.Sprintf("app-%02d", i)] = &Counts{InBytes: 1}
		}
		rows := compactHistoryApps(h, false)
		if got := rows["(other)"]; len(got) != 2 || got[0] != uint64(1001) || got[1] != uint64(0) {
			t.Fatalf("apps other bucket=%#v, want [1001 0]", got)
		}
	})

	t.Run("devices", func(t *testing.T) {
		h := &historyAccumulator{devices: make(map[string]*DeviceRow)}
		h.devices["(other)"] = &DeviceRow{Name: "(other)", Counts: Counts{InBytes: 1000}}
		for i := 0; i < 9; i++ {
			key := fmt.Sprintf("device-%02d", i)
			h.devices[key] = &DeviceRow{Name: key, Counts: Counts{InBytes: 1}}
		}
		rows := compactHistoryDevices(h, false)
		if got := rows["(other)"]; len(got) != 3 || got[0] != uint64(1001) || got[1] != uint64(0) {
			t.Fatalf("device other bucket=%#v, want [1001 0 (other)]", got)
		}
	})

	t.Run("hosts", func(t *testing.T) {
		h := &historyAccumulator{hosts: make(map[string]*HostRow)}
		h.hosts["(other)"] = &HostRow{Name: "(other)", Counts: Counts{InBytes: 1000}}
		for i := 0; i < 13; i++ {
			key := fmt.Sprintf("host-%02d", i)
			h.hosts[key] = &HostRow{Name: key, Counts: Counts{InBytes: 1}}
		}
		rows := compactHistoryHosts(h, false)
		if got := rows["(other)"]; len(got) != 2 || got[0] != uint64(1001) || got[1] != uint64(0) {
			t.Fatalf("host other bucket=%#v, want [1001 0]", got)
		}
	})
}

func TestHistoryTopKUnselectedWarningsCompeteByVolume(t *testing.T) {
	t.Run("apps", func(t *testing.T) {
		h := &historyAccumulator{apps: make(map[string]*Counts)}
		for i := 0; i < 10; i++ {
			key := fmt.Sprintf("warn-%02d ⚠", i)
			h.apps[key] = &Counts{InBytes: 1000, Warn: true}
		}
		for i := 0; i < 13; i++ {
			key := fmt.Sprintf("regular-%02d", i)
			h.apps[key] = &Counts{InBytes: 100}
		}
		rows := compactHistoryApps(h, false)
		for i := 0; i < 10; i++ {
			key := fmt.Sprintf("warn-%02d ⚠", i)
			if _, ok := rows[historyKey(key)]; !ok {
				t.Fatalf("warning %q was folded even though it should win the second top-K pass", key)
			}
		}
		if got := rows["(other)"]; len(got) != 2 || got[0] != uint64(300) {
			t.Fatalf("apps other bucket=%#v, want three omitted regular rows = 300 bytes", got)
		}
	})

	t.Run("devices", func(t *testing.T) {
		h := &historyAccumulator{devices: make(map[string]*DeviceRow)}
		for i := 0; i < 9; i++ {
			key := fmt.Sprintf("warn-device-%02d", i)
			h.devices[key] = &DeviceRow{Name: key + " ⚠", Warn: true, Counts: Counts{InBytes: 1000}}
		}
		for i := 0; i < 9; i++ {
			key := fmt.Sprintf("regular-device-%02d", i)
			h.devices[key] = &DeviceRow{Name: key, Counts: Counts{InBytes: 100}}
		}
		rows := compactHistoryDevices(h, false)
		if _, ok := rows["warn-device-08"]; !ok {
			t.Fatalf("ninth warning was not considered in the second device top-K pass: %#v", rows)
		}
		if got := rows["(other)"]; len(got) != 3 || got[0] != uint64(200) {
			t.Fatalf("device other bucket=%#v, want two omitted regular rows = 200 bytes", got)
		}
	})

	t.Run("hosts", func(t *testing.T) {
		h := &historyAccumulator{hosts: make(map[string]*HostRow)}
		for i := 0; i < 10; i++ {
			key := fmt.Sprintf("warn-host-%02d ⚠", i)
			h.hosts[key] = &HostRow{Name: key, Warn: true, Counts: Counts{InBytes: 1000}}
		}
		for i := 0; i < 13; i++ {
			key := fmt.Sprintf("regular-host-%02d", i)
			h.hosts[key] = &HostRow{Name: key, Counts: Counts{InBytes: 100}}
		}
		rows := compactHistoryHosts(h, false)
		for i := 0; i < 10; i++ {
			key := fmt.Sprintf("warn-host-%02d ⚠", i)
			if _, ok := rows[historyKey(key)]; !ok {
				t.Fatalf("warning host %q was folded in the second top-K pass", key)
			}
		}
		if got := rows["(other)"]; len(got) != 2 || got[0] != uint64(300) {
			t.Fatalf("host other bucket=%#v, want three omitted regular rows = 300 bytes", got)
		}
	})
}

func TestTooltipRelationRoundingMatchesShippedAWKFormatters(t *testing.T) {
	referenceAWK(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped aggregator reference: %v", err)
	}
	relJSON, err := extractAWKFunction(string(reference), "rel_json")
	if err != nil {
		t.Fatal(err)
	}
	topJSON, err := extractAWKFunction(string(reference), "top_json")
	if err != nil {
		t.Fatal(err)
	}

	items := map[string]*historyRelated{
		"higher": {
			Name: "higher", InBytes: 1, InRemainder: 0.5,
			OutBytes: 2, OutRemainder: 0.5,
		},
		"half": {Name: "half", InRemainder: 0.5},
	}

	var prelude strings.Builder
	prelude.WriteString("function json_text(s) { return s }\n")
	prelude.WriteString("function dev_label(s) { return s }\nBEGIN {\n")
	prelude.WriteString("ok = \"a\" SUBSEP \"owner\"; rl_n[ok] = 2\n")
	prelude.WriteString("rl_b[ok,1]=\"higher\"; rl_i[ok,1]=1.5; rl_o[ok,1]=2.5\n")
	prelude.WriteString("rl_b[ok,2]=\"half\"; rl_i[ok,2]=0.5; rl_o[ok,2]=0\n")
	prelude.WriteString("print rel_json(\"a\",\"owner\",0)\n")
	prelude.WriteString("key = \"a\" SUBSEP \"owner\"; xn[key]=2\n")
	prelude.WriteString("xa[key,1]=\"higher\"; xi[key,1]=1.5; xo[key,1]=2.5\n")
	prelude.WriteString("xa[key,2]=\"half\"; xi[key,2]=0.5; xo[key,2]=0\n")
	prelude.WriteString("print \"{\\\"x\\\":0\" top_json(\"a\",\"owner\",0) \"}\"\n}")

	awkFile := filepath.Join(t.TempDir(), "tooltip_fractional.awk")
	awkSource := prelude.String() + relJSON + topJSON
	if err := os.WriteFile(awkFile, []byte(awkSource), 0600); err != nil {
		t.Fatal(err)
	}
	awkOutput, err := referenceAWKCommand(t, "-f", awkFile).CombinedOutput()
	if err != nil {
		t.Fatalf("execute original tooltip formatters: %v\n%s", err, awkOutput)
	}
	lines := bytes.Split(bytes.TrimSpace(awkOutput), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("AWK formatter output lines=%d, want 2: %q", len(lines), awkOutput)
	}

	goRelations, err := json.Marshal(historyRelatedRows(items, false))
	if err != nil {
		t.Fatal(err)
	}
	if !jsonEqual(goRelations, lines[0]) {
		t.Fatalf("rel_json fractional output differs:\nGo:  %s\nAWK: %s", goRelations, lines[0])
	}

	goLive := liveTooltipRows(items, false)
	goTop := make([][]any, 0, len(goLive))
	for _, raw := range goLive {
		row := raw.([]any)
		goTop = append(goTop, row)
	}
	goTopJSON, err := json.Marshal(map[string]any{"x": 0, "top": goTop})
	if err != nil {
		t.Fatal(err)
	}
	if !jsonEqual(goTopJSON, lines[1]) {
		t.Fatalf("top_json fractional output differs:\nGo:  %s\nAWK: %s", goTopJSON, lines[1])
	}
}

func jsonEqual(left, right []byte) bool {
	var l, r any
	if json.Unmarshal(left, &l) != nil || json.Unmarshal(right, &r) != nil {
		return bytes.Equal(bytes.TrimSpace(left), bytes.TrimSpace(right))
	}
	return reflect.DeepEqual(l, r)
}

func formatTestKey(format string, value int) string {
	return fmt.Sprintf(format, value)
}

func TestHistoryAppTopKMatchesShippedAWKFunction(t *testing.T) {
	referenceAWK(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped aggregator reference: %v", err)
	}
	function, err := extractAWKFunction(string(reference), "hist_topk")
	if err != nil {
		t.Fatal(err)
	}

	h := &historyAccumulator{apps: make(map[string]*Counts)}
	var prelude strings.Builder
	prelude.WriteString("function json_text(s) { return s }\nBEGIN {\n")
	prelude.WriteString("nc = 14\n")
	for i := 0; i < 13; i++ {
		name := fmt.Sprintf("fraction-%02d", i)
		in := 0.4 + float64(i)*0.01
		out := 0.2
		c := &Counts{}
		adjustCountsBytes(c, true, in)
		adjustCountsBytes(c, false, out)
		h.apps[name] = c
		prelude.WriteString(fmt.Sprintf("cn[%d]=%q; ci[%d]=%.17g; co[%d]=%.17g; ca[%d]=0; cr[%d]=\"\"\n", i+1, name, i+1, in, i+1, out, i+1, i+1))
	}
	h.apps["largest"] = &Counts{InBytes: 4}
	h.apps["(other)"] = &Counts{InBytes: 1000}
	prelude.WriteString("cn[14]=\"largest\"; ci[14]=4; co[14]=0; ca[14]=0; cr[14]=\"\"\n")
	prelude.WriteString("cn[15]=\"(other)\"; ci[15]=1000; co[15]=0; ca[15]=0; cr[15]=\"\"\n")
	prelude.WriteString("nc = 15\n")
	prelude.WriteString("print \"{\" hist_topk(12, 0, nc) \"}\"\n}\n")

	awkFile := filepath.Join(t.TempDir(), "hist_topk.awk")
	awkSource := prelude.String() + function
	if err := os.WriteFile(awkFile, []byte(awkSource), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := referenceAWKCommand(t, "-f", awkFile)
	awkOutput, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("execute original hist_topk(): %v\n%s", err, awkOutput)
	}

	var want map[string][]any
	if err := json.Unmarshal(bytes.TrimSpace(awkOutput), &want); err != nil {
		t.Fatalf("decode AWK hist_topk output %q: %v", awkOutput, err)
	}
	goJSON, err := json.Marshal(compactHistoryApps(h, false))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string][]any
	if err := json.Unmarshal(goJSON, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Go history top-k differs from original AWK hist_topk():\nGo:  %s\nAWK: %s", goJSON, bytes.TrimSpace(awkOutput))
	}
}

func TestHistoryWarnedTopKMatchesShippedAWKFunction(t *testing.T) {
	referenceAWK(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	reference, err := os.ReadFile(filepath.Join(root, "traffic-chart_original", "trafficchart-agg"))
	if err != nil {
		t.Fatalf("read shipped aggregator reference: %v", err)
	}
	function, err := extractAWKFunction(string(reference), "hist_topk")
	if err != nil {
		t.Fatal(err)
	}

	h := &historyAccumulator{apps: make(map[string]*Counts)}
	var prelude strings.Builder
	prelude.WriteString("function json_text(s) { return s }\nBEGIN {\n")
	for i := 0; i < 10; i++ {
		name := fmt.Sprintf("warn-%02d ⚠", i)
		h.apps[name] = &Counts{InBytes: 1000, Warn: true}
		index := i + 1
		prelude.WriteString(fmt.Sprintf("cn[%d]=%q; ci[%d]=1000; co[%d]=0; ca[%d]=1; cr[%d]=\"\"\n", index, name, index, index, index, index))
	}
	for i := 0; i < 13; i++ {
		name := fmt.Sprintf("regular-%02d", i)
		h.apps[name] = &Counts{InBytes: 100}
		index := 11 + i
		prelude.WriteString(fmt.Sprintf("cn[%d]=%q; ci[%d]=100; co[%d]=0; ca[%d]=0; cr[%d]=\"\"\n", index, name, index, index, index, index))
	}
	h.apps["(other)"] = &Counts{InBytes: 2000}
	prelude.WriteString("cn[24]=\"(other)\"; ci[24]=2000; co[24]=0; ca[24]=0; cr[24]=\"\"\n")
	prelude.WriteString("nc=24; print \"{\" hist_topk(12,0,nc) \"}\"\n}\n")

	awkFile := filepath.Join(t.TempDir(), "hist_warned_topk.awk")
	if err := os.WriteFile(awkFile, []byte(prelude.String()+function), 0600); err != nil {
		t.Fatal(err)
	}
	awkOutput, err := referenceAWKCommand(t, "-f", awkFile).CombinedOutput()
	if err != nil {
		t.Fatalf("execute original hist_topk(): %v\n%s", err, awkOutput)
	}
	goJSON, err := json.Marshal(compactHistoryApps(h, false))
	if err != nil {
		t.Fatal(err)
	}
	if !jsonEqual(goJSON, awkOutput) {
		t.Fatalf("Go warned/other top-k differs from original AWK hist_topk():\nGo:  %s\nAWK: %s", goJSON, bytes.TrimSpace(awkOutput))
	}
}

func extractAWKFunction(source, name string) (string, error) {
	marker := "function " + name + "("
	start := strings.Index(source, marker)
	if start < 0 {
		return "", fmt.Errorf("function %s not found in reference", name)
	}

	// AWK programs embedded in shell scripts often indent declarations.
	// Scan each complete line after the function signature and recognize
	// the next declaration after trimming leading whitespace.
	lineStartRel := strings.IndexByte(source[start:], '\n')
	if lineStartRel < 0 {
		return "", fmt.Errorf("end of function %s not found in reference", name)
	}
	lineStart := start + lineStartRel + 1
	for lineStart < len(source) {
		lineEndRel := strings.IndexByte(source[lineStart:], '\n')
		if lineEndRel < 0 {
			break
		}
		lineEnd := lineStart + lineEndRel
		if strings.HasPrefix(strings.TrimSpace(source[lineStart:lineEnd]), "function ") {
			return source[start:lineStart] + "\n", nil
		}
		lineStart = lineEnd + 1
	}
	return "", fmt.Errorf("end of function %s not found in reference", name)
}

func TestHistoryHostTopKUsesAWKHashWalkOrderForEqualScores(t *testing.T) {
	h := &historyAccumulator{hosts: make(map[string]*HostRow)}
	keys := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m"}
	for _, key := range keys {
		h.hosts[key] = &HostRow{Name: key, Counts: Counts{InBytes: 100}}
	}
	order := []string{"f", "c", "h", "a", "g", "b", "e", "d", "i", "j", "k", "l", "m"}
	rows := compactHistoryHosts(h, false, order)
	for _, key := range order[:12] {
		if _, ok := rows[key]; !ok {
			t.Fatalf("AWK-earlier equal-score host %q was omitted: %#v", key, rows)
		}
	}
	if _, ok := rows[order[12]]; ok {
		t.Fatalf("last equal-score AWK candidate %q should be folded", order[12])
	}
	if got := rows["(other)"]; len(got) != 2 || got[0] != uint64(100) {
		t.Fatalf("other bucket=%#v, want [100 0]", got)
	}
}

func TestLiveTooltipOwnersUseAWKHashWalkOrderForEqualVolumes(t *testing.T) {
	owners := make(map[string]int)
	for i := 0; i < liveTooltipOwnerLimit+1; i++ {
		owners[fmt.Sprintf("host-%02d", i)] = 100
	}
	order := make([]string, 0, len(owners))
	for i := liveTooltipOwnerLimit; i >= 0; i-- {
		order = append(order, fmt.Sprintf("host-%02d", i))
	}
	got := topTooltipOwners(owners, func(v int) float64 { return float64(v) }, liveTooltipOwnerLimit, order)
	if !got["host-30"] || got["host-00"] {
		t.Fatalf("equal-volume tooltip owner selection did not preserve AWK order: got host-30=%v host-00=%v", got["host-30"], got["host-00"])
	}
}
