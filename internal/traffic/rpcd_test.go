package traffic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestRPCDListAndUnknownAction(t *testing.T) {
	if len(rpcMethods) == 0 {
		t.Fatal("empty RPC method declaration")
	}
	var methods map[string]json.RawMessage
	if err := json.Unmarshal(rpcMethods, &methods); err != nil {
		t.Fatalf("invalid method list: %v", err)
	}
	for _, name := range []string{"get_stats", "get_domain_status", "get_domain_groups", "update_domains", "restart", "reset_history"} {
		if _, ok := methods[name]; !ok {
			t.Errorf("missing RPC method %q", name)
		}
	}
	if err := RunRPCD([]string{"invalid"}); err == nil {
		t.Fatal("expected unknown action error")
	}
}

func TestRPCDomainGroupsFiltersSortsAndDeduplicates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "groups")
	content := "category-zeta\nnot-a-group\ncategory-alpha\ncategory-zeta\ncategory--\ncategory-\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := rpcDomainGroups(&output, path); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Groups    []string `json:"groups"`
		Available bool     `json:"available"`
	}
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Available || !reflect.DeepEqual(got.Groups, []string{"category--", "category-alpha", "category-zeta"}) {
		t.Fatalf("unexpected RPC groups: %+v", got)
	}
}

func TestRPCDomainGroupsMatchesShippedBusyBoxAWK(t *testing.T) {
	busybox := requireBusyBox(t)
	path := filepath.Join(t.TempDir(), "groups")
	content := "category-zeta\n" +
		"category-alpha\n" +
		"category-zeta\n" +
		" category-leading\n" +
		"category-trailing \n" +
		"\tcategory-tab-leading\n" +
		"category-cr\r\n" +
		"category-nbsp\u00a0suffix\n" +
		"category-nel\u0085suffix\n" +
		strings.Repeat("x", 70*1024) + "\n" +
		"category-after-long-line\n" +
		"   \n" +
		"not-a-group\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	// This is the exact record predicate used by luci.trafficchart:
	// awk 'NF && /^category-[a-z0-9-]+$/ { print $0 }' | sort -u.
	cmd := exec.Command(busybox, "awk", `NF && /^category-[a-z0-9-]+$/ { print $0 }`, path)
	awkOutput, err := cmd.Output()
	if err != nil {
		t.Fatalf("run shipped BusyBox awk predicate: %v", err)
	}
	want := strings.FieldsFunc(string(awkOutput), func(r rune) bool { return r == '\n' })
	sort.Strings(want)
	want = compactAdjacentStrings(want)

	var output bytes.Buffer
	if err := rpcDomainGroups(&output, path); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Groups    []string `json:"groups"`
		Available bool     `json:"available"`
	}
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatalf("decode rpcd response %q: %v", output.String(), err)
	}
	if !got.Available || !reflect.DeepEqual(got.Groups, want) {
		t.Fatalf("rpcDomainGroups=%q available=%v, BusyBox awk/sort=%q", got.Groups, got.Available, want)
	}
}

func compactAdjacentStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}

func TestParseSystemUptimeMatchesShippedBusyBoxReadAndCase(t *testing.T) {
	busybox := requireBusyBox(t)
	cases := []string{
		"123.45 67.89\n",
		"  123.45\t67.89\n",
		"123\n",
		"123.45\r 67.89\n",
		"123.45\u00a056.78 9\n",
		"1e3 9\n",
		".5 9\n",
		"\n",
	}
	const shell = "IFS=' \t\n'; read -r first rest; first=${first%.*}; case \"$first\" in ''|*[!0-9]*) printf invalid;; *) printf '%s' \"$first\";; esac"
	for _, input := range cases {
		cmd := exec.Command(busybox, "sh", "-c", shell)
		cmd.Stdin = strings.NewReader(input)
		wantBytes, err := cmd.Output()
		if err != nil {
			t.Fatalf("BusyBox read for %q: %v", input, err)
		}
		want := string(wantBytes)
		got, gotErr := parseSystemUptime([]byte(input))
		if want == "invalid" {
			if gotErr == nil {
				t.Errorf("parseSystemUptime(%q)=%d, BusyBox shell rejects it", input, got)
			}
			continue
		}
		if gotErr != nil || strconv.FormatInt(got, 10) != want {
			t.Errorf("parseSystemUptime(%q)=(%d,%v), BusyBox shell=%q", input, got, gotErr, want)
		}
	}
}

func TestRPCLiveSnapshotStatusMatchesShippedBusyBoxShell(t *testing.T) {
	busybox := requireBusyBox(t)
	cases := []struct {
		name   string
		source string
		uptime string
	}{
		{name: "fresh compact", source: `{"up":100.25,"load":{"interval":2}}`, uptime: "105"},
		{name: "stale compact", source: `{"up":100.25,"load":{"interval":2}}`, uptime: "120"},
		{name: "future is stale", source: `{"up":200.0,"load":{"interval":2}}`, uptime: "100"},
		{name: "missing up", source: `{"load":{"interval":2}}`, uptime: "100"},
		{name: "space after up colon", source: `{"up": 100.0,"load":{"interval":2}}`, uptime: "105"},
		{name: "exponent up rejected", source: `{"up":1e2,"load":{"interval":2}}`, uptime: "105"},
		{name: "decimal followed by exponent truncated at last dot", source: `{"up":100.5e+2,"load":{"interval":2}}`, uptime: "105"},
		{name: "spaced interval resets interval", source: `{"up":100.0,"load":{"interval": 20}}`, uptime: "115"},
		{name: "invalid interval resets interval", source: `{"up":100.0,"load":{"interval":"20"}}`, uptime: "111"},
	}
	const shell = `AGG_JSON=$1; fp_up=$2; K_UP='"up":'; K_LOAD='"load":{'; K_IV='"interval":'; fp_t=${AGG_JSON#*"$K_UP"}; fp_t=${fp_t%%,*}; fp_t=${fp_t%.*}; fp_iv=${AGG_JSON#*"$K_LOAD"}; fp_iv=${fp_iv#*"$K_IV"}; fp_iv=${fp_iv%%,*}; case "$fp_iv" in ''|*[!0-9]*) fp_iv=0;; esac; fp_lim=$((2 * fp_iv + 5)); [ 10 -ge "$fp_lim" ] && fp_lim=10; fp_up=${fp_up%.*}; case "$fp_t$fp_up" in ''|*[!0-9]*) printf unreadable;; *) if [ "$fp_up" -ge "$fp_t" ] && [ $((fp_up - fp_t)) -le "$fp_lim" ]; then printf fresh; else printf stale; fi;; esac`
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(busybox, "sh", "-c", shell, "rpcd-test", tc.source, tc.uptime)
			wantBytes, err := cmd.Output()
			if err != nil {
				t.Fatalf("run BusyBox freshness logic: %v", err)
			}
			got := rpcLiveSnapshotStatus([]byte(tc.source), mustParseInt64(t, tc.uptime))
			if got != string(wantBytes) {
				t.Fatalf("rpcLiveSnapshotStatus=%q, BusyBox shell=%q", got, wantBytes)
			}
		})
	}
}

func mustParseInt64(t *testing.T, value string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRPCLiveStatsMatchesShellFirst4096ByteCheckAndPassesThroughFile(t *testing.T) {
	uptime, err := readSystemUptime()
	if err != nil {
		t.Skipf("/proc/uptime unavailable: %v", err)
	}
	outDir := t.TempDir()
	path := filepath.Join(outDir, "classes.json")
	prefix := fmt.Sprintf(`{"up":%d.75,"load":{"interval":1},"payload":"`, uptime)
	data := prefix + strings.Repeat("x", 5000) + `not-json`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := rpcLiveStats(&output, outDir); err != nil {
		t.Fatal(err)
	}
	// `cat "$AGG_FILE"`: byte for byte, no newline added.
	if got, want := output.String(), data; got != want {
		t.Fatalf("rpcLiveStats did not pass through complete original file (got %d bytes, want %d)", len(got), len(want))
	}

	// The original only inspects head -c 4096. A valid freshness marker after
	// that boundary is invisible and must not rescue the response.
	late := strings.Repeat(" ", 4096) + prefix + strings.Repeat("x", 5000)
	if err := os.WriteFile(path, []byte(late), 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := rpcLiveStats(&output, outDir); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"error": "aggregator data unreadable - /etc/init.d/trafficchart restart"`) {
		t.Fatalf("freshness marker beyond first 4096 bytes was accepted: %s", output.String())
	}
}

func TestRPCDomainGroupsEmptyFileReturnsEmptyArray(t *testing.T) {
	path := filepath.Join(t.TempDir(), "groups")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := rpcDomainGroups(&output, path); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(output.String()); got != `{"groups":[],"available":true}` {
		t.Fatalf("unexpected empty-groups reply: %s", got)
	}
}

func TestRPCTDomainGroupsMissing(t *testing.T) {
	var output bytes.Buffer
	if err := rpcDomainGroups(&output, filepath.Join(t.TempDir(), "missing")); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(output.String()); got != `{"groups":[],"available":false}` {
		t.Fatalf("unexpected missing-groups reply: %s", got)
	}
}

func TestRPCDomainStatusNumericSanitizationMatchesBusyBoxCase(t *testing.T) {
	busybox := requireBusyBox(t)
	cases := []string{
		"0", "12", "00012", "999999999999999999999999999999999999",
		"", " 12", "12 ", "12\r", "+12", "-1", "1.2", "1e3", "\u00a012", "12\n34",
	}
	const shell = `value=$1; case "$value" in ''|*[!0-9]*) value=0;; esac; printf '%s' "$value"`
	for _, input := range cases {
		cmd := exec.Command(busybox, "sh", "-c", shell, "rpcd-test", input)
		wantBytes, err := cmd.Output()
		if err != nil {
			t.Fatalf("BusyBox numeric case for %q: %v", input, err)
		}
		want := string(wantBytes)
		got := shellRPCDecimal(input)
		if got != want {
			t.Errorf("shellRPCDecimal(%q)=%q, BusyBox shell=%q", input, got, want)
		}
	}
}

func TestRPCDomainStatusMarksOrphanedRunningUpdate(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state")
	lockPath := filepath.Join(dir, "update.lock")
	state := "status=RUNNING\nmessage=Updating\nrules=12\nprevious_rules=10\nchanged=yes\nlast_attempt=123\nlast_attempt_text=now\nlast_success=100\nlast_success_text=before\n"
	if err := os.WriteFile(statePath, []byte(state), 0600); err != nil {
		t.Fatal(err)
	}
	var stale bytes.Buffer
	if err := rpcDomainStatus(&stale, statePath, lockPath); err != nil {
		t.Fatal(err)
	}
	var staleReply map[string]any
	if err := json.Unmarshal(stale.Bytes(), &staleReply); err != nil {
		t.Fatal(err)
	}
	if staleReply["status"] != "FAILED" || staleReply["rules"] != float64(12) {
		t.Fatalf("expected stale RUNNING to become FAILED, got %v", staleReply)
	}

	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	defer lockFile.Close()
	defer syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	var active bytes.Buffer
	if err := rpcDomainStatus(&active, statePath, lockPath); err != nil {
		t.Fatal(err)
	}
	var activeReply map[string]any
	if err := json.Unmarshal(active.Bytes(), &activeReply); err != nil {
		t.Fatal(err)
	}
	if activeReply["status"] != "RUNNING" {
		t.Fatalf("active updater was marked stale: %v", activeReply)
	}
}

func TestRPCDomainStatusMatchesShippedSedCRAndMissingKeySemantics(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state")
	lockPath := filepath.Join(dir, "lock")
	state := "status=FAILED\r\n" +
		"message=first\rmiddle\r\n" +
		"rules=12\r\n" +
		"previous_rules=7\n" +
		"last_attempt=123\r\n" +
		"last_attempt_text=when\r\n" +
		"last_success=99\n" +
		"last_success_text=before\r\n"
	if err := os.WriteFile(statePath, []byte(state), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := rpcDomainStatus(&output, statePath, lockPath); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(output.Bytes(), &got); err != nil {
		t.Fatalf("decode rpcd status %q: %v", output.String(), err)
	}
	if got["status"] != "FAILED" || got["message"] != "firstmiddle" || got["rules"] != float64(0) ||
		got["previous_rules"] != float64(7) || got["last_attempt"] != float64(0) ||
		got["last_attempt_text"] != "when" || got["last_success"] != float64(99) ||
		got["last_success_text"] != "before" || got["changed"] != "" {
		t.Fatalf("rpcd status did not preserve sed/case behavior: %#v", got)
	}
}

func TestRPCResetCommandSubstitutionMatchesBusyBoxShell(t *testing.T) {
	busybox := requireBusyBox(t)
	cases := []struct {
		name  string
		value string
	}{
		{name: "ordinary newline", value: "123\n"},
		{name: "multiple trailing newlines", value: "123\n\n"},
		{name: "leading space", value: " 123\n"},
		{name: "trailing space", value: "123 \n"},
		{name: "trailing tab", value: "123\t\n"},
		{name: "trailing CR", value: "123\r\n"},
		{name: "embedded newline", value: "123\n456\n"},
		{name: "only newline", value: "\n"},
	}
	const shell = `value=$(cat); case "$value" in ''|*[!0-9]*) printf invalid;; *) printf '%s' "$value";; esac`
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(busybox, "sh", "-c", shell)
			cmd.Stdin = strings.NewReader(tc.value)
			wantBytes, err := cmd.Output()
			if err != nil {
				t.Fatalf("BusyBox command substitution: %v", err)
			}
			got := shellCommandSubstitution([]byte(tc.value))
			_, numeric := parseASCIIDecimalInt(got)
			gotStatus := got
			if !numeric || got == "0" {
				gotStatus = "invalid"
			}
			if gotStatus != string(wantBytes) {
				t.Fatalf("Go command substitution/case=%q, BusyBox shell=%q", gotStatus, wantBytes)
			}
		})
	}
	if got := shellCommandSubstitution([]byte("request-id \n")); got != "request-id " {
		t.Fatalf("command substitution trimmed non-LF whitespace: %q", got)
	}
}

func TestRPCHistoryNumericParametersAndPagination(t *testing.T) {
	dir := t.TempDir()
	rows := []string{
		`{"t":1,"dt":300,"in":1,"out":2,"a":{},"d":{},"h":{},"sh":{}}`,
		`{"t":2,"dt":300,"in":2,"out":3,"a":{},"d":{},"h":{},"sh":{}}`,
		`{"t":3,"dt":300,"in":3,"out":4,"a":{},"d":{},"h":{},"sh":{}}`,
		`{"t":4,"dt":300,"in":4,"out":5,"a":{},"d":{},"h":{},"sh":{}}`,
		`{"t":5,"dt":300,"in":5,"out":6,"a":{},"d":{},"h":{},"sh":{}}`,
	}
	if err := os.WriteFile(filepath.Join(dir, "history.json"), []byte("[\n"+strings.Join(rows, ",\n")+"\n]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var first bytes.Buffer
	request := rpcHistoryRequest{History: 1, Tier: "5m", N: json.RawMessage(`2`), Skip: json.RawMessage(`0`)}
	if err := rpcHistory(&first, dir, request); err != nil {
		t.Fatal(err)
	}
	var firstReply struct {
		NextSkip int `json:"nextSkip"`
		Buckets  []struct {
			T int `json:"t"`
		} `json:"buckets"`
	}
	if err := json.Unmarshal(first.Bytes(), &firstReply); err != nil {
		t.Fatal(err)
	}
	if firstReply.NextSkip != 2 || len(firstReply.Buckets) != 2 || firstReply.Buckets[0].T != 4 || firstReply.Buckets[1].T != 5 {
		t.Fatalf("first page/cursor incorrect: %s", first.String())
	}
	var second bytes.Buffer
	request.Skip = json.RawMessage(fmt.Sprint(firstReply.NextSkip))
	if err := rpcHistory(&second, dir, request); err != nil {
		t.Fatal(err)
	}
	var secondReply struct {
		NextSkip int `json:"nextSkip"`
		Buckets  []struct {
			T int `json:"t"`
		} `json:"buckets"`
	}
	if err := json.Unmarshal(second.Bytes(), &secondReply); err != nil {
		t.Fatal(err)
	}
	if secondReply.NextSkip != 4 || len(secondReply.Buckets) != 2 || secondReply.Buckets[0].T != 2 || secondReply.Buckets[1].T != 3 {
		t.Fatalf("second page/cursor incorrect: %s", second.String())
	}
}

func TestRPCHistoryCountAndSkipSanitizationMatchesBusyBoxShell(t *testing.T) {
	busybox := requireBusyBox(t)
	cases := []string{
		"", "0", "000", "1", "001", "000800", "0801", "801",
		"0000000000000000000000000001", "0000000000000000000000000800",
		"0000000000000000000000000801", "999999999999999999999999999999",
		" 1", "1 ", "1\r", "\u00a01", "+1", "1.0", "-1",
	}
	const countShell = `HN=$1; case "$HN" in ''|*[!0-9]*) HN=800;; *) while [ "${HN#0}" != "$HN" ]; do HN=${HN#0}; done; [ -n "$HN" ] || HN=0; if [ "$HN" = 0 ]; then HN=800; elif [ "${#HN}" -gt 3 ]; then HN=800; elif [ "$HN" -gt 800 ]; then HN=800; fi;; esac; printf '%s' "$HN"`
	const skipShell = `HS=$1; case "$HS" in ''|*[!0-9]*) HS=0;; *) while [ "${HS#0}" != "$HS" ]; do HS=${HS#0}; done; [ -n "$HS" ] || HS=0; [ "${#HS}" -le 9 ] || HS=999999999;; esac; printf '%s' "$HS"`
	for _, input := range cases {
		t.Run(fmt.Sprintf("token_%q", input), func(t *testing.T) {
			countCmd := exec.Command(busybox, "sh", "-c", countShell, "rpcd-test", input)
			countOutput, err := countCmd.Output()
			if err != nil {
				t.Fatalf("BusyBox count sanitization: %v", err)
			}
			skipCmd := exec.Command(busybox, "sh", "-c", skipShell, "rpcd-test", input)
			skipOutput, err := skipCmd.Output()
			if err != nil {
				t.Fatalf("BusyBox skip sanitization: %v", err)
			}
			count, _ := strconv.Atoi(string(countOutput))
			skip, _ := strconv.Atoi(string(skipOutput))
			if got := sanitizeHistoryCount(input); got != count {
				t.Errorf("sanitizeHistoryCount(%q)=%d, BusyBox shell=%d", input, got, count)
			}
			if got := sanitizeHistorySkip(input); got != skip {
				t.Errorf("sanitizeHistorySkip(%q)=%d, BusyBox shell=%d", input, got, skip)
			}
		})
	}
}

func TestRPCHistoryDimensionAndSlimTransform(t *testing.T) {
	row := json.RawMessage(`{"t":1,"a":{"app":[1,2,[["dest",3,4]]]},"d":{"device":[5,6,"label",[["app",7,8]]]},"h":{"host":[9,10,[["device",11,12]]]},"sh":{"rx":[0,0,0]}}`)
	got, err := transformHistoryRow(row, "d", true)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(got, &object); err != nil {
		t.Fatal(err)
	}
	if _, ok := object["a"]; ok {
		t.Fatal("app dimension was not removed")
	}
	if _, ok := object["h"]; ok {
		t.Fatal("host dimension was not removed")
	}
	var devices map[string][]json.RawMessage
	if err := json.Unmarshal(object["d"], &devices); err != nil {
		t.Fatal(err)
	}
	tuple := devices["device"]
	if len(tuple) != 3 || string(tuple[2]) != `"label"` {
		t.Fatalf("related rows not removed or device label lost: %s", object["d"])
	}
}

func TestRPCHistoryTextTransformMatchesShippedBusyBoxAWK(t *testing.T) {
	busybox := requireBusyBox(t)
	cases := []struct {
		name string
		row  string
		dim  string
		slim bool
	}{
		{
			name: "dimension app preserves original key and number spelling",
			row:  `{"t":1,"dt":300,"in":1.00,"out":2e+0,"a":{"app":[1,2,[ ["dest",3,4] ]]},"d":{"device":[5,6]},"h":{"host":[7,8]},"sh":{"rx":[0,0,0]}}`,
			dim:  "a",
		},
		{
			name: "dimension device preserves source whitespace",
			row:  `{"t":2, "a":{"a":[1,2]}, "d":{"d":[3,4]}, "h":{"h":[5,6]}, "sh":{"s":0}}`,
			dim:  "d",
		},
		{
			name: "dimension host",
			row:  `{"t":3,"a":{},"d":{},"h":{"host":[1,2]},"sh":{}}`,
			dim:  "h",
		},
		{
			name: "missing and out-of-order markers leave row unchanged",
			row:  `{"t":4,"h":{},"a":{},"d":{},"sh":{}}`,
			dim:  "a",
		},
		{
			name: "slim removes exactly matching related arrays",
			row:  `{"t":5,"a":{"app":[1,2,[["dest",3,4],["dest2",5,6,"label"]]],"keep":[1,2,[["negative",-1,2]]]},"d":{"dev":[4,5,[["host",6,7]]]},"h":{"host":[8,9]},"sh":{}}`,
			slim: true,
		},
		{
			name: "combined dimension and slim",
			row:  `{"t":6,"a":{"app":[1,2,[["dest",3,4]]]},"d":{"dev":[4,5,[["app",6,7]]]},"h":{"host":[8,9,[["dev",10,11]]]},"sh":{}}`,
			dim:  "d",
			slim: true,
		},
	}
	const awk = `{
sub(/,$/, "")
if (DIM != "") {
    pa = index($0, ",\"a\":{"); pd = index($0, ",\"d\":{")
    ph = index($0, ",\"h\":{"); ps = index($0, ",\"sh\":")
    if (pa > 0 && pd > pa && ph > pd && ps > ph) {
        keep = (DIM == "a") ? substr($0, pa, pd - pa) : (DIM == "d") ? substr($0, pd, ph - pd) : substr($0, ph, ps - ph)
        $0 = substr($0, 1, pa - 1) keep substr($0, ps)
    }
}
if (SLIM == 1) gsub(/,\[\["[^"]*",(0|[1-9][0-9]*),(0|[1-9][0-9]*)(,"[^"]*")?\](,\["[^"]*",(0|[1-9][0-9]*),(0|[1-9][0-9]*)(,"[^"]*")?\])*\]/, "")
printf "%s", $0
}`
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"awk", "-v", "DIM=" + tc.dim, "-v", "SLIM="}
			if tc.slim {
				args[len(args)-1] = "SLIM=1"
			} else {
				args[len(args)-1] = "SLIM=0"
			}
			args = append(args, awk)
			cmd := exec.Command(busybox, args...)
			cmd.Stdin = strings.NewReader(tc.row + "\n")
			want, err := cmd.Output()
			if err != nil {
				t.Fatalf("BusyBox awk: %v", err)
			}
			got, err := transformHistoryRow(json.RawMessage(tc.row), tc.dim, tc.slim)
			if err != nil {
				t.Fatalf("Go transform: %v", err)
			}
			if string(got) != string(want) {
				t.Fatalf("history transform mismatch\nGo:      %s\nBusyBox: %s", got, want)
			}
		})
	}
}

func TestRPCHistoryPaginationMatchesShippedBusyBoxAWK(t *testing.T) {
	busybox := requireBusyBox(t)
	const shell = `tail -n "$1" "$2" | awk -v N="$3" -v SKIP="$4" -v TIER="$5" -v MAXB="$6" -v DIM="$7" -v SLIM="$8" '
/^\{/ {
    sub(/,$/, "")
    if (DIM != "") {
        pa = index($0, ",\"a\":{"); pd = index($0, ",\"d\":{")
        ph = index($0, ",\"h\":{"); ps = index($0, ",\"sh\":")
        if (pa > 0 && pd > pa && ph > pd && ps > ph) {
            keep = (DIM == "a") ? substr($0, pa, pd - pa) : (DIM == "d") ? substr($0, pd, ph - pd) : substr($0, ph, ps - ph)
            $0 = substr($0, 1, pa - 1) keep substr($0, ps)
        }
    }
    if (SLIM == 1) gsub(/,\[\["[^"]*",(0|[1-9][0-9]*),(0|[1-9][0-9]*)(,"[^"]*")?\](,\["[^"]*",(0|[1-9][0-9]*),(0|[1-9][0-9]*)(,"[^"]*")?\])*\]/, "")
    b[++c] = $0
}
END {
    s = c - SKIP - N + 1; if (s < 1) s = 1
    e = c - SKIP; if (e > c) e = c; if (e < 1) e = 0
    MAXB -= length("{\"tier\":\"" TIER "\",\"nextSkip\":999999999,\"buckets\":[]}")
    if (MAXB < 0) MAXB = 0
    tot = 0
    for (i = e; i >= s; i--) { tot += length(b[i]) + 1; if (tot > MAXB) { s = i + 1; break } }
    if (e >= 1) {
        if (s <= e) nextskip = c - s + 1
        else nextskip = c - e + 1
    } else nextskip = SKIP
    printf "{\"tier\":\"%s\",\"nextSkip\":%.0f,\"buckets\":[", TIER, nextskip
    for (i = s; i <= e; i++) printf "%s%s", (i > s ? "," : ""), b[i]
    print "]}"
}'`
	type scenario struct {
		name string
		rows []string
		tier string
		n    int
		skip int
		dim  string
		slim int
	}
	makeRow := func(index int) string {
		return fmt.Sprintf(`{"t":%d,"dt":300,"in":1.00,"out":2e+0,"a":{"app":[1,2,[["dest",3,4]]]},"d":{"device":[5,6,[["app",7,8]]]},"h":{"host":[9,10]},"sh":{"rx":[0,0,0]}}`, index)
	}
	rows := make([]string, 7)
	for i := range rows {
		rows[i] = makeRow(i + 1)
	}
	largeRows := []string{
		`{"t":1,"payload":"` + strings.Repeat("a", 170000) + `"}`,
		`{"t":2,"payload":"` + strings.Repeat("b", 170000) + `"}`,
		`{"t":3,"payload":"` + strings.Repeat("c", 170000) + `"}`,
	}
	cases := []scenario{
		{name: "tail window pagination and combined transforms", rows: rows, tier: "1h", n: 3, skip: 1, dim: "d", slim: 1},
		{name: "insufficient retained history", rows: rows[:2], tier: "5m", n: 10, skip: 0},
		{name: "byte budget trims oldest selected bucket", rows: largeRows, tier: "1d", n: 3, skip: 0},
		{name: "skip beyond retained history", rows: rows, tier: "5m", n: 2, skip: 30},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			fileName := "history.json"
			if tc.tier == "1h" {
				fileName = "history_1h.json"
			} else if tc.tier == "1d" {
				fileName = "history_1d.json"
			}
			content := "[\n" + strings.Join(tc.rows, ",\n") + "\n]\n"
			path := filepath.Join(dir, fileName)
			if err := os.WriteFile(path, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			request := rpcHistoryRequest{
				History: 1,
				Tier:    tc.tier,
				N:       json.RawMessage(strconv.Itoa(tc.n)),
				Skip:    json.RawMessage(strconv.Itoa(tc.skip)),
				Dim:     tc.dim,
				Slim:    tc.slim,
			}
			var got bytes.Buffer
			if err := rpcHistory(&got, dir, request); err != nil {
				t.Fatalf("rpcHistory: %v", err)
			}

			lineLimit := sanitizeHistoryCount(strconv.Itoa(tc.n)) + sanitizeHistorySkip(strconv.Itoa(tc.skip)) + 2
			cmd := exec.Command(busybox, "sh", "-c", shell,
				"rpc-history-test", strconv.Itoa(lineLimit), path,
				strconv.Itoa(tc.n), strconv.Itoa(tc.skip), tc.tier,
				strconv.Itoa(rpcHistoryMaxBytes), tc.dim, strconv.Itoa(tc.slim))
			want, err := cmd.Output()
			if err != nil {
				t.Fatalf("shipped BusyBox AWK pipeline: %v", err)
			}
			if got.String() != string(want) {
				t.Fatalf("RPC history differs from shipped AWK\nGo:      %q\nBusyBox: %q", got.String(), want)
			}
		})
	}
}
