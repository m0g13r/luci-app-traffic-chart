package traffic

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestIIDMapsPrivacyPrefixToSameDevice(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 4 * time.Second})
	ula := "fd00:0000:0000:0001:aaaa:bbbb:cccc:dddd"
	gua := "2001:0db8:0000:0001:aaaa:bbbb:cccc:dddd"
	a.ipMAC = map[string]string{ula: "aa:bb:cc:dd:ee:01"}
	a.learnV6Identity(time.Now())
	if got := a.macOf(gua); got != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("iid lookup = %q", got)
	}
	// Dieselbe Interface-ID bei zwei MACs: gesperrt.
	a.ipMAC[strings.Replace(ula, "fd00", "fd01", 1)] = "aa:bb:cc:dd:ee:02"
	a.learnV6Identity(time.Now())
	if got := a.macOf(gua); got != "" {
		t.Fatalf("ambiguous iid must not resolve, got %q", got)
	}
}

func TestAddressMemorySurvivesNeighbourExpiry(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 4 * time.Second})
	k := "2001:0db8:0000:0001:1111:2222:3333:4444"
	a.ipMAC = map[string]string{k: "aa:bb:cc:dd:ee:03"}
	a.learnV6Identity(time.Now())
	a.ipMAC = map[string]string{}
	if a.macOf(k) != "aa:bb:cc:dd:ee:03" {
		t.Fatal("amac lost")
	}
	a.learnV6Identity(time.Now().Add(amacKeep + time.Hour))
	if a.macOf(k) != "" {
		t.Fatal("amac must expire")
	}
}

func TestUnresolvedV6FileAndEarlyRefresh(t *testing.T) {
	dir := t.TempDir()
	a := NewAggregator(Config{OutputDir: dir, Interval: 4 * time.Second})
	now := time.Now()
	a.awkPoll = 9
	a.noteUnresolvedV6(netip.MustParseAddr("2001:db8::5"), now)
	if !a.v6UnresolvedNew(now, 9) {
		t.Fatal("expected early refresh request")
	}
	a.writeUnresolvedV6(now, 9)
	b, err := os.ReadFile(filepath.Join(dir, "unresolved_v6"))
	if err != nil || !strings.Contains(string(b), "2001:0db8:0000:0000:0000:0000:0000:0005") {
		t.Fatalf("unresolved file: %q %v", b, err)
	}
	// With INTERVAL=4, AWK startup fixes V6_STALE_POLLS at 15. The strict
	// greater-than check means it survives age 15 and is removed at age 16.
	if !a.v6UnresolvedNew(now.Add(2*time.Minute), 24) {
		t.Fatal("entry at exactly V6_STALE_POLLS must still be eligible")
	}
	a.writeUnresolvedV6(now.Add(2*time.Minute), 24)
	if _, err := os.Stat(filepath.Join(dir, "unresolved_v6")); err != nil {
		t.Fatalf("entry at exactly stale poll limit was removed: %v", err)
	}
	a.writeUnresolvedV6(now.Add(3*time.Minute), 25)
	if _, err := os.Stat(filepath.Join(dir, "unresolved_v6")); err == nil {
		t.Fatal("entry older than V6_STALE_POLLS must be removed")
	}
}

func TestUnresolvedV6IIDInferenceDoesNotSuppressAWKRefreshList(t *testing.T) {
	dir := t.TempDir()
	a := NewAggregator(Config{OutputDir: dir, Interval: 4 * time.Second})
	now := time.Now()
	ip := netip.MustParseAddr("2001:db8:1::1234:5678")
	k := addrKey(ip)
	a.awkPoll = 20
	a.noteUnresolvedV6(ip, now)

	// The original v6_unresolved_new()/write_unresolved() check only hmac
	// and amac, not iidmac. IID inference may classify a device, but does
	// not remove this address from the active helper re-resolution list.
	iid := iidOf(k)
	if iid == "" {
		t.Fatalf("test IPv6 address has no stable IID: %s", k)
	}
	a.v6id().iidMAC[iid] = "aa:bb:cc:dd:ee:42"
	if !a.v6UnresolvedNew(now, 20) {
		t.Fatal("IID-only inference unexpectedly suppressed unresolved_v6 refresh")
	}
	a.writeUnresolvedV6(now, 20)
	path := filepath.Join(dir, "unresolved_v6")
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), k) {
		t.Fatalf("IID-only inference removed unresolved_v6 entry: %q, %v", b, err)
	}

	// Direct neighbour or address-memory knowledge does suppress it, as in
	// the two explicit AWK membership checks.
	a.ipMAC[k] = "aa:bb:cc:dd:ee:42"
	if a.v6UnresolvedNew(now, 20) {
		t.Fatal("direct hmac entry must suppress unresolved refresh")
	}
	a.writeUnresolvedV6(now, 20)
	if _, err := os.Stat(path); err == nil {
		t.Fatal("direct hmac entry must remove unresolved_v6 entry")
	}
}

func TestV6UnresolvedStalenessUsesStartupPollCountNotWallTime(t *testing.T) {
	for _, tc := range []struct {
		name      string
		interval  time.Duration
		wantPolls uint64
	}{
		{name: "4s startup interval", interval: 4 * time.Second, wantPolls: 15},
		{name: "20s adaptive ceiling is irrelevant", interval: 20 * time.Second, wantPolls: 3},
		{name: "long interval has two-poll floor", interval: 60 * time.Second, wantPolls: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			a := NewAggregator(Config{OutputDir: dir, Interval: tc.interval})
			if got := a.v6id().stalePolls; got != tc.wantPolls {
				t.Fatalf("V6_STALE_POLLS=%d, want %d", got, tc.wantPolls)
			}
			now := time.Now()
			a.awkPoll = 100
			a.noteUnresolvedV6(netip.MustParseAddr("2001:db8::6"), now)
			// Adaptive polling can stretch beyond the nominal 60-second stale window
			// while the AWK generation age remains unchanged. Wall time alone must
			// not prune it; 110s is still inside V6_FIRST_SEC=120.
			if !a.v6UnresolvedNew(now.Add(110*time.Second), 100) {
				t.Fatal("entry was treated as stale by wall-clock age alone")
			}
			a.writeUnresolvedV6(now.Add(110*time.Second), 100)
			if _, err := os.Stat(filepath.Join(dir, "unresolved_v6")); err != nil {
				t.Fatalf("wall-clock delay removed poll-fresh entry: %v", err)
			}
			if !a.v6UnresolvedNew(now.Add(110*time.Second), 100+tc.wantPolls) {
				t.Fatal("entry at exact poll limit should remain refresh-eligible")
			}
			a.writeUnresolvedV6(now.Add(110*time.Second), 100+tc.wantPolls+1)
			if _, err := os.Stat(filepath.Join(dir, "unresolved_v6")); err == nil {
				t.Fatal("entry beyond poll limit was not pruned")
			}
		})
	}
}

func TestV6StalePollCountMatchesBusyBoxAWKInt(t *testing.T) {
	for _, tc := range []struct {
		intervalSeconds string
		interval        time.Duration
	}{
		{intervalSeconds: "1", interval: time.Second},
		{intervalSeconds: "4", interval: 4 * time.Second},
		{intervalSeconds: "20", interval: 20 * time.Second},
		{intervalSeconds: "30", interval: 30 * time.Second},
		{intervalSeconds: "60", interval: 60 * time.Second},
		{intervalSeconds: "120", interval: 120 * time.Second},
	} {
		cmd := referenceAWKCommand(t, `BEGIN { interval=`+tc.intervalSeconds+`; n=int(60/interval+0.5); if(n<2)n=2; printf "%d", n }`)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("BusyBox V6_STALE_POLLS reference: %v", err)
		}
		want, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
		if err != nil {
			t.Fatalf("parse BusyBox V6_STALE_POLLS %q: %v", out, err)
		}
		if got := v6StalePollCount(tc.interval); got != want {
			t.Fatalf("v6StalePollCount(%s)=%d, BusyBox=%d", tc.interval, got, want)
		}
	}
}

func TestUnresolvedV6FirstSeenUsesOuterPollStart(t *testing.T) {
	a := NewAggregator(Config{OutputDir: t.TempDir(), Interval: 4 * time.Second})
	pollStart := time.Unix(1_700_000_000, 0)
	a.awkPoll = 17
	a.currentPollStart = pollStart
	a.deviceIdentityUncapped(netip.MustParseAddr("2001:db8::7"))
	key := "2001:0db8:0000:0000:0000:0000:0000:0007"
	if got := a.v6id().first[key]; !got.Equal(pollStart) {
		t.Fatalf("first-seen time=%s, want outer loop t0 %s", got, pollStart)
	}
	if got := a.v6id().seen[key]; got != 17 {
		t.Fatalf("first-seen poll=%d, want AWK n=17", got)
	}
}

func TestV6StaleRemovalStrictGenerationMatchesAWK(t *testing.T) {
	for _, tc := range []struct {
		interval string
		seconds  time.Duration
	}{
		{interval: "4", seconds: 4 * time.Second},
		{interval: "20", seconds: 20 * time.Second},
		{interval: "60", seconds: 60 * time.Second},
	} {
		stale := v6StalePollCount(tc.seconds)
		for _, delta := range []uint64{stale - 1, stale, stale + 1} {
			cmd := referenceAWKCommand(t, `BEGIN {
				INTERVAL=`+tc.interval+`
				V6_STALE_POLLS=int(60/INTERVAL+0.5); if(V6_STALE_POLLS<2)V6_STALE_POLLS=2
				n=100+`+strconv.FormatUint(delta, 10)+`; v6seen["2001:db8::1"]=100
				age=n-v6seen["2001:db8::1"]
				printf "%d %d", (age>V6_STALE_POLLS), (age<=V6_STALE_POLLS)
			}`)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("BusyBox unresolved-v6 expiry reference interval=%s delta=%d: %v", tc.interval, delta, err)
			}
			fields := strings.Fields(string(out))
			if len(fields) != 2 {
				t.Fatalf("BusyBox unresolved-v6 expiry output=%q", out)
			}
			wantDrop, err := strconv.ParseBool(fields[0])
			if err != nil {
				t.Fatalf("parse AWK drop flag %q: %v", fields[0], err)
			}
			wantEligible, err := strconv.ParseBool(fields[1])
			if err != nil {
				t.Fatalf("parse AWK eligibility flag %q: %v", fields[1], err)
			}
			age := pollAge(100+delta, 100)
			gotDrop := age > stale
			gotEligible := age <= stale
			if gotDrop != wantDrop || gotEligible != wantEligible {
				t.Fatalf("interval=%s age=%d: Go drop/eligible=%t/%t, AWK=%t/%t", tc.interval, delta, gotDrop, gotEligible, wantDrop, wantEligible)
			}
		}
	}
}
