package traffic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func testDNSName(name string) []byte {
	var wire []byte
	for _, label := range stringsSplitDNS(name) {
		wire = append(wire, byte(len(label)))
		wire = append(wire, label...)
	}
	return append(wire, 0)
}

func stringsSplitDNS(name string) []string {
	var labels []string
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			if i > start {
				labels = append(labels, name[start:i])
			}
			start = i + 1
		}
	}
	return labels
}

func testDNSQuery(id uint16, name string, qtype uint16) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], id)
	binary.BigEndian.PutUint16(message[2:4], 0x0100)
	binary.BigEndian.PutUint16(message[4:6], 1)
	message = append(message, testDNSName(name)...)
	question := make([]byte, 4)
	binary.BigEndian.PutUint16(question[0:2], qtype)
	binary.BigEndian.PutUint16(question[2:4], 1)
	return append(message, question...)
}

func testDNSMultiQuestionQuery(id uint16, questions ...struct {
	name   string
	qtype  uint16
	qclass uint16
}) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], id)
	binary.BigEndian.PutUint16(message[2:4], 0x0100)
	binary.BigEndian.PutUint16(message[4:6], uint16(len(questions)))
	for _, q := range questions {
		message = append(message, testDNSName(q.name)...)
		question := make([]byte, 4)
		binary.BigEndian.PutUint16(question[0:2], q.qtype)
		binary.BigEndian.PutUint16(question[2:4], q.qclass)
		message = append(message, question...)
	}
	return message
}

func testDNSClassAResponse(id uint16, qname string, qclass uint16, owner string, rrclass uint16, address string, ttl uint32) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], id)
	binary.BigEndian.PutUint16(message[2:4], 0x8180)
	binary.BigEndian.PutUint16(message[4:6], 1)
	binary.BigEndian.PutUint16(message[6:8], 1)
	message = append(message, testDNSName(qname)...)
	question := make([]byte, 4)
	binary.BigEndian.PutUint16(question[0:2], 1)
	binary.BigEndian.PutUint16(question[2:4], qclass)
	message = append(message, question...)
	message = append(message, testDNSName(owner)...)
	rr := make([]byte, 10)
	binary.BigEndian.PutUint16(rr[0:2], 1) // A
	binary.BigEndian.PutUint16(rr[2:4], rrclass)
	binary.BigEndian.PutUint32(rr[4:8], ttl)
	binary.BigEndian.PutUint16(rr[8:10], 4)
	message = append(message, rr...)
	ip := netip.MustParseAddr(address).As4()
	return append(message, ip[:]...)
}

func testDNSAResponse(id uint16, name string, address string, ttl uint32) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], id)
	binary.BigEndian.PutUint16(message[2:4], 0x8180)
	binary.BigEndian.PutUint16(message[4:6], 1)
	binary.BigEndian.PutUint16(message[6:8], 1)
	message = append(message, testDNSName(name)...)
	question := make([]byte, 4)
	binary.BigEndian.PutUint16(question[0:2], 1)
	binary.BigEndian.PutUint16(question[2:4], 1)
	message = append(message, question...)
	message = append(message, 0xc0, 0x0c, 0, 1, 0, 1)
	rr := make([]byte, 6)
	binary.BigEndian.PutUint32(rr[0:4], ttl)
	binary.BigEndian.PutUint16(rr[4:6], 4)
	message = append(message, rr...)
	ip := netip.MustParseAddr(address).As4()
	return append(message, ip[:]...)
}

func testDNSCNAMEAResponse(id uint16, name, target, address string, qtype uint16, ttl uint32) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], id)
	binary.BigEndian.PutUint16(message[2:4], 0x8180)
	binary.BigEndian.PutUint16(message[4:6], 1)
	binary.BigEndian.PutUint16(message[6:8], 2)
	message = append(message, testDNSName(name)...)
	question := make([]byte, 4)
	binary.BigEndian.PutUint16(question[0:2], qtype)
	binary.BigEndian.PutUint16(question[2:4], 1)
	message = append(message, question...)
	// The CNAME owner points at the question name.
	message = append(message, 0xc0, 0x0c, 0, 5, 0, 1)
	rr := make([]byte, 6)
	binary.BigEndian.PutUint32(rr[0:4], ttl)
	targetWire := testDNSName(target)
	binary.BigEndian.PutUint16(rr[4:6], uint16(len(targetWire)))
	message = append(message, rr...)
	message = append(message, targetWire...)
	// The A owner is the alias target and is intentionally not compressed so
	// the fixture is independent of the exact preceding CNAME wire offset.
	message = append(message, testDNSName(target)...)
	message = append(message, 0, 1, 0, 1)
	binary.BigEndian.PutUint32(rr[0:4], ttl)
	binary.BigEndian.PutUint16(rr[4:6], 4)
	message = append(message, rr...)
	ip := netip.MustParseAddr(address).As4()
	return append(message, ip[:]...)
}

func runShippedDNSOnce(t *testing.T, input string, now int64) string {
	t.Helper()
	bb := requireBusyBox(t)
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	script := filepath.Join(root, "traffic-chart_original", "trafficchart-dns")
	common := filepath.Join(root, "traffic-chart_original", "trafficchart-common")
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	outDir := filepath.Join(dir, "out")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bb, filepath.Join(bin, "awk")); err != nil {
		t.Fatal(err)
	}
	date := writeFixtureFile(t, bin, "date", fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' '%d'\n", now))
	if err := os.Chmod(date, 0o755); err != nil {
		t.Fatal(err)
	}
	rules := writeFixtureFile(t, dir, "domains", "")
	// The seeded differential can invoke this oracle hundreds of times in a
	// full package run. Bound each shell invocation and kill its whole process
	// group on timeout; killing only /bin/sh can leave BusyBox awk orphaned.
	const oracleTimeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), oracleTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return nil
		}
		return err
	}
	cmd.WaitDelay = time.Second
	cmd.Stdin = strings.NewReader(input)
	cmd.Env = []string{
		"PATH=" + bin + ":/usr/bin:/bin",
		"AWK=awk",
		"ONCE=1",
		"OUT_DIR=" + outDir,
		"RULES_FILE=" + rules,
		"TC_COMMON=" + common,
		"DNS_KEEP_HOURS=48",
	}
	output, runErr := cmd.CombinedOutput()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("run shipped trafficchart-dns under BusyBox exceeded %s; process group was terminated\n%s", oracleTimeout, output)
	}
	if runErr != nil {
		t.Fatalf("run shipped trafficchart-dns under BusyBox: %v\n%s", runErr, output)
	}
	mapData, err := os.ReadFile(filepath.Join(outDir, "dns.map"))
	if os.IsNotExist(err) {
		// Some local BusyBox builds stub awk's system() as a successful no-op,
		// leaving the reader's final staging file in place instead of renaming it.
		// These tests compare parser output, not the shell's publish operation.
		staged, globErr := filepath.Glob(filepath.Join(outDir, "dns.map.tmp.*"))
		if globErr != nil {
			t.Fatalf("find staged shipped DNS map: %v", globErr)
		}
		if len(staged) == 0 {
			return ""
		}
		mapData, err = os.ReadFile(staged[len(staged)-1])
	}
	if err != nil {
		t.Fatalf("read shipped DNS map: %v", err)
	}
	return string(mapData)
}

func TestDNSMultiQuestionSelectsFirstSupportedQuestionLikeShippedAWK(t *testing.T) {
	const now = int64(1_800_000_100)
	const client, server = "192.0.2.21", "198.51.100.53"
	const port, id = uint16(53021), uint16(4662)
	const ignored, selected, address = "ignored.example", "wanted.example", "203.0.113.43"

	legacy := fmt.Sprintf("%d IP %s.%d > %s.53: %d+ TXT? %s., A? %s., AAAA? later.example.\n", now, client, port, server, id, ignored, selected)
	legacy += fmt.Sprintf("%d IP %s.53 > %s.%d: %d 1/0/0 %s. 120 IN A %s\n", now+1, server, client, port, id, selected, address)
	want := runShippedDNSOnce(t, legacy, now)
	wantRow := fmt.Sprintf("%s\t%s\t%s\t\t%d\t\t%d\n", client, address, selected, now+121, now+121+48*3600)
	if want != wantRow {
		t.Fatalf("shipped trafficchart-dns did not select the first supported question: got %q, want %q", want, wantRow)
	}

	out := t.TempDir()
	rules := writeFixtureFile(t, out, "domains", "")
	observer := newDNSObserver(out, rules, 48*3600, nil)
	query := testDNSMultiQuestionQuery(id,
		struct {
			name   string
			qtype  uint16
			qclass uint16
		}{ignored, 16, 1},
		struct {
			name   string
			qtype  uint16
			qclass uint16
		}{selected, 1, 1},
		struct {
			name   string
			qtype  uint16
			qclass uint16
		}{"later.example", 28, 1},
	)
	observer.processDNSMessage(client, server, port, 53, "udp", query, time.Unix(now, 0))
	response := testDNSAResponse(id, selected, address, 120)
	observer.processDNSMessage(server, client, 53, port, "udp", response, time.Unix(now+1, 0))
	if err := observer.flush(now+1, true); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "dns.map"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("Go multi-question handling differs from shipped BusyBox-AWK:\nGo:  %q\nAWK: %q", got, want)
	}
}

func TestDNSNonINClassOwnerAndTTLFallbackMatchShippedAWK(t *testing.T) {
	const now = int64(1_800_000_300)
	const client, server = "192.0.2.41", "198.51.100.53"
	const port, id = uint16(53041), uint16(4664)
	const address = "203.0.113.64"

	t.Run("non-IN question class is not filtered for an IN answer", func(t *testing.T) {
		const queriedName = "qclass.example"
		legacy := fmt.Sprintf("%d IP %s.%d > %s.53: %d+ A? %s. CH\n", now, client, port, server, id, queriedName)
		legacy += fmt.Sprintf("%d IP %s.53 > %s.%d: %d 1/0/0 %s. 300 IN A %s\n", now+1, server, client, port, id, queriedName, address)
		want := runShippedDNSOnce(t, legacy, now)
		wantRow := fmt.Sprintf("%s\t%s\t%s\t\t%d\t\t%d\n", client, address, queriedName, now+301, now+301+48*3600)
		if want != wantRow {
			t.Fatalf("shipped trafficchart-dns unexpectedly filtered non-IN QCLASS: got %q, want %q", want, wantRow)
		}

		out := t.TempDir()
		rules := writeFixtureFile(t, out, "domains", "")
		observer := newDNSObserver(out, rules, 48*3600, nil)
		query := testDNSMultiQuestionQuery(id, struct {
			name          string
			qtype, qclass uint16
		}{queriedName, 1, 3})
		response := testDNSAResponse(id, queriedName, address, 300)
		observer.processDNSMessage(client, server, port, 53, "udp", query, time.Unix(now, 0))
		observer.processDNSMessage(server, client, 53, port, "udp", response, time.Unix(now+1, 0))
		if err := observer.flush(now+1, true); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(out, "dns.map"))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Fatalf("Go QCLASS behavior differs from shipped BusyBox-AWK:\nGo:  %q\nAWK: %q", got, want)
		}
	})

	t.Run("CHAOS token becomes legacy owner with 60-second TTL", func(t *testing.T) {
		const queriedName = "ch"
		legacy := fmt.Sprintf("%d IP %s.%d > %s.53: %d+ A? %s. CH\n", now, client, port, server, id, queriedName)
		legacy += fmt.Sprintf("%d IP %s.53 > %s.%d: %d 1/0/0 unrelated.example. 300 CH A %s\n", now+1, server, client, port, id, address)
		want := runShippedDNSOnce(t, legacy, now)
		wantRow := fmt.Sprintf("%s\t%s\t%s\t\t%d\t\t%d\n", client, address, queriedName, now+61, now+61+48*3600)
		if want != wantRow {
			t.Fatalf("shipped trafficchart-dns did not preserve the non-IN class-token owner/TTL behavior: got %q, want %q", want, wantRow)
		}

		out := t.TempDir()
		rules := writeFixtureFile(t, out, "domains", "")
		observer := newDNSObserver(out, rules, 48*3600, nil)
		query := testDNSMultiQuestionQuery(id, struct {
			name          string
			qtype, qclass uint16
		}{queriedName, 1, 3})
		response := testDNSClassAResponse(id, queriedName, 3, "unrelated.example", 3, address, 300)
		observer.processDNSMessage(client, server, port, 53, "udp", query, time.Unix(now, 0))
		observer.processDNSMessage(server, client, 53, port, "udp", response, time.Unix(now+1, 0))
		if err := observer.flush(now+1, true); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(out, "dns.map"))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Fatalf("Go non-IN class handling differs from shipped BusyBox-AWK:\nGo:  %q\nAWK: %q", got, want)
		}
	})

	t.Run("non-IN class token does not match an unrelated queried name", func(t *testing.T) {
		const queriedName = "unrelated.example"
		legacy := fmt.Sprintf("%d IP %s.%d > %s.53: %d+ A? %s. CH\n", now, client, port, server, id, queriedName)
		legacy += fmt.Sprintf("%d IP %s.53 > %s.%d: %d 1/0/0 unrelated.example. 300 CH A %s\n", now+1, server, client, port, id, address)
		if got := runShippedDNSOnce(t, legacy, now); got != "" {
			t.Fatalf("shipped parser unexpectedly used the actual non-IN RR owner: %q", got)
		}

		out := t.TempDir()
		rules := writeFixtureFile(t, out, "domains", "")
		observer := newDNSObserver(out, rules, 48*3600, nil)
		query := testDNSQuery(id, queriedName, 1)
		response := testDNSClassAResponse(id, queriedName, 1, queriedName, 3, address, 300)
		observer.processDNSMessage(client, server, port, 53, "udp", query, time.Unix(now, 0))
		observer.processDNSMessage(server, client, 53, port, "udp", response, time.Unix(now+1, 0))
		if err := observer.flush(now+1, true); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(out, "dns.map"))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("Go learned a non-IN record that the shipped parser rejects by its class-token owner: %q", got)
		}
	})
}

func TestDNSMultiQuestionCountBeyondLegacy64LimitMatchesShippedAWK(t *testing.T) {
	const now = int64(1_800_000_200)
	const client, server = "192.0.2.31", "198.51.100.53"
	const port, id = uint16(53031), uint16(4663)
	const selected, address = "wanted-after-many-questions.example", "203.0.113.53"

	questions := make([]struct {
		name   string
		qtype  uint16
		qclass uint16
	}, 0, 66)
	var legacy strings.Builder
	fmt.Fprintf(&legacy, "%d IP %s.%d > %s.53: %d+ ", now, client, port, server, id)
	for i := 0; i < 65; i++ {
		name := fmt.Sprintf("ignored-%02d.example", i)
		questions = append(questions, struct {
			name   string
			qtype  uint16
			qclass uint16
		}{name, 16, 1})
		if i > 0 {
			legacy.WriteString(", ")
		}
		fmt.Fprintf(&legacy, "TXT? %s.", name)
	}
	questions = append(questions, struct {
		name   string
		qtype  uint16
		qclass uint16
	}{selected, 1, 1})
	legacy.WriteString(", A? " + selected + ".\n")
	fmt.Fprintf(&legacy, "%d IP %s.53 > %s.%d: %d 1/0/0 %s. 120 IN A %s\n",
		now+1, server, client, port, id, selected, address)

	want := runShippedDNSOnce(t, legacy.String(), now)
	wantRow := fmt.Sprintf("%s\t%s\t%s\t\t%d\t\t%d\n", client, address, selected, now+121, now+121+48*3600)
	if want != wantRow {
		t.Fatalf("shipped trafficchart-dns did not scan beyond 64 questions: got %q, want %q", want, wantRow)
	}

	out := t.TempDir()
	rules := writeFixtureFile(t, out, "domains", "")
	observer := newDNSObserver(out, rules, 48*3600, nil)
	query := testDNSMultiQuestionQuery(id, questions...)
	observer.processDNSMessage(client, server, port, 53, "udp", query, time.Unix(now, 0))
	response := testDNSAResponse(id, selected, address, 120)
	observer.processDNSMessage(server, client, 53, port, "udp", response, time.Unix(now+1, 0))
	if err := observer.flush(now+1, true); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "dns.map"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("Go QDCOUNT>64 handling differs from shipped BusyBox-AWK:\nGo:  %q\nAWK: %q", got, want)
	}
}

func TestDecodeDNSMessageAcceptsMoreThan4096StructurallyValidRecords(t *testing.T) {
	const count = 4097
	message := make([]byte, 12, 12+count*11)
	binary.BigEndian.PutUint16(message[2:4], 0x8180)
	binary.BigEndian.PutUint16(message[6:8], count)
	for i := 0; i < count; i++ {
		// Root owner, unknown type, IN class, zero TTL, empty RDATA.
		message = append(message, 0, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0)
	}
	decoded, err := decodeDNSMessage(message)
	if err != nil {
		t.Fatalf("valid message with %d records was rejected: %v", count, err)
	}
	if !decoded.response || len(decoded.answers) != 0 {
		t.Fatalf("unexpected result for unknown records: response=%v answers=%#v", decoded.response, decoded.answers)
	}
}

func TestDNSUnmatchedCNAMEResponseFallbackMatchesShippedBusyBoxAWK(t *testing.T) {
	const now = int64(1_800_000_000)
	const client, server, clientPort = "192.0.2.10", "198.51.100.53", uint16(53000)
	const queriedName, targetName, answerIP = "foo.example", "bar.example", "203.0.113.42"
	legacyRecord := fmt.Sprintf("%d IP %s.53 > %s.%d: 4660 2/0/0 %s. 120 IN CNAME %s., %s. 120 IN A %s\n",
		now, server, client, clientPort, queriedName, targetName, targetName, answerIP)
	want := runShippedDNSOnce(t, legacyRecord, now)
	wantRow := fmt.Sprintf("%s\t%s\t%s\t\t%d\t\t%d\n", client, answerIP, targetName, now+120, now+120+48*3600)
	if want != wantRow {
		t.Fatalf("shipped trafficchart-dns did not exercise the unmatched CNAME fallback: got %q, want %q", want, wantRow)
	}

	for _, tc := range []struct {
		name  string
		qtype uint16
	}{
		{name: "A question", qtype: 1},
		// With no pending request, AWK has no remembered qtype and therefore
		// does not apply the A/AAAA request-type filter to response records.
		{name: "unrecognized question type", qtype: 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := t.TempDir()
			rules := writeFixtureFile(t, out, "domains", "")
			observer := newDNSObserver(out, rules, 48*3600, nil)
			message := testDNSCNAMEAResponse(4660, queriedName, targetName, answerIP, tc.qtype, 120)
			observer.processDNSMessage(server, client, 53, clientPort, "udp", message, time.Unix(now, 0))
			if err := observer.flush(now, true); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(out, "dns.map"))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != want {
				t.Fatalf("Go DNS map differs from shipped BusyBox-AWK fallback:\nGo:  %q\nAWK: %q", got, want)
			}
		})
	}

	t.Run("unmatched response without a CNAME does not invent a hostname", func(t *testing.T) {
		legacyRecord := fmt.Sprintf("%d IP %s.53 > %s.%d: 4661 1/0/0 %s. 120 IN A %s\n",
			now, server, client, clientPort, queriedName, answerIP)
		if got := runShippedDNSOnce(t, legacyRecord, now); got != "" {
			t.Fatalf("shipped trafficchart-dns learned an answer without a query or CNAME: %q", got)
		}
		out := t.TempDir()
		rules := writeFixtureFile(t, out, "domains", "")
		observer := newDNSObserver(out, rules, 48*3600, nil)
		message := testDNSAResponse(4661, queriedName, answerIP, 120)
		observer.processDNSMessage(server, client, 53, clientPort, "udp", message, time.Unix(now, 0))
		if err := observer.flush(now, true); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(out, "dns.map"))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("Go invented a hostname for an unmatched response without CNAME: %q", got)
		}
	})
}

func TestDNSReverseAliasPropagationOrderMatchesShippedBusyBoxAWK(t *testing.T) {
	const now = int64(1_800_000_000)
	const client, server = "192.0.2.10", "198.51.100.53"
	const target, address = "target.example", "203.0.113.88"
	parents := []string{"p000.example", "p089.example", "p198.example"}

	var legacy strings.Builder
	for i, parent := range parents {
		port := 53000 + i
		id := 1001 + i
		queryAt := now + int64(i*2)
		responseAt := queryAt + 1
		fmt.Fprintf(&legacy, "%d IP %s.%d > %s.53: %d+ A? %s.\n",
			queryAt, client, port, server, id, parent)
		fmt.Fprintf(&legacy, "%d IP %s.53 > %s.%d: %d 0/1/0 %s. 300 IN CNAME %s.\n",
			responseAt, server, client, port, id, parent, target)
	}
	finalQueryAt := now + 6
	finalResponseAt := now + 7
	fmt.Fprintf(&legacy, "%d IP %s.53003 > %s.53: 1004+ A? %s.\n",
		finalQueryAt, client, server, target)
	fmt.Fprintf(&legacy, "%d IP %s.53 > %s.53003: 1004 1/0/0 %s. 300 IN A %s\n",
		finalResponseAt, server, client, target, address)

	want := runShippedDNSOnce(t, legacy.String(), now)
	if want == "" {
		t.Fatal("shipped trafficchart-dns did not emit reverse-alias mappings")
	}

	out := t.TempDir()
	rules := writeFixtureFile(t, out, "domains", "")
	observer := newDNSObserver(out, rules, 48*3600, nil)
	for i, parent := range parents {
		responseAt := now + int64(i*2+1)
		observer.processAnswers(client, parent, "A", []dnsAnswer{{
			Owner: parent, Type: "CNAME", Value: target, TTL: 300,
		}}, responseAt)
	}
	observer.processAnswers(client, target, "A", []dnsAnswer{{
		Owner: target, Type: "A", Value: address, TTL: 300,
	}}, finalResponseAt)
	if err := observer.flush(finalResponseAt, true); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "dns.map"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("Go reverse-alias propagation/flush order differs from shipped BusyBox-AWK:\nGo:\n%s\nAWK:\n%s", got, want)
	}
}

func testDNSResponseWithShortCNAMERData(id uint16, name, address string) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], id)
	binary.BigEndian.PutUint16(message[2:4], 0x8180)
	binary.BigEndian.PutUint16(message[4:6], 1)
	binary.BigEndian.PutUint16(message[6:8], 2)
	message = append(message, testDNSName(name)...)
	question := make([]byte, 4)
	binary.BigEndian.PutUint16(question[0:2], 1)
	binary.BigEndian.PutUint16(question[2:4], 1)
	message = append(message, question...)
	// The CNAME says its RDATA is only one byte (the label length 3).
	// The following RR starts with the three bytes "foo" and a root label,
	// which an unchecked decoder would incorrectly consume as the CNAME.
	message = append(message, 0xc0, 0x0c, 0, 5, 0, 1)
	rr := make([]byte, 6)
	binary.BigEndian.PutUint32(rr[0:4], 120)
	binary.BigEndian.PutUint16(rr[4:6], 1)
	message = append(message, rr...)
	message = append(message, 3)                               // RDLENGTH=1: deliberately truncated CNAME RDATA.
	message = append(message, 3, 'f', 'o', 'o', 0, 0, 1, 0, 1) // next RR owner + A/IN.
	binary.BigEndian.PutUint32(rr[0:4], 120)
	binary.BigEndian.PutUint16(rr[4:6], 4)
	message = append(message, rr...)
	ip := netip.MustParseAddr(address).As4()
	return append(message, ip[:]...)
}

func TestDecodeDNSCNAMEAllowsCompressedTargetWithinRData(t *testing.T) {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], 0x7715)
	binary.BigEndian.PutUint16(message[2:4], 0x8180)
	binary.BigEndian.PutUint16(message[4:6], 1)
	binary.BigEndian.PutUint16(message[6:8], 1)
	message = append(message, testDNSName("query.example.test")...)
	question := make([]byte, 4)
	binary.BigEndian.PutUint16(question[0:2], 1)
	binary.BigEndian.PutUint16(question[2:4], 1)
	message = append(message, question...)
	message = append(message, 0xc0, 0x0c, 0, 5, 0, 1)
	rdata := []byte{4, 'e', 'd', 'g', 'e', 0xc0, 18} // edge + pointer to example.test in QNAME.
	rr := make([]byte, 6)
	binary.BigEndian.PutUint32(rr[0:4], 120)
	binary.BigEndian.PutUint16(rr[4:6], uint16(len(rdata)))
	message = append(message, rr...)
	message = append(message, rdata...)
	decoded, err := decodeDNSMessage(message)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.answers) != 1 || decoded.answers[0].Type != "CNAME" || decoded.answers[0].Value != "edge.example.test" {
		t.Fatalf("compressed CNAME decode=%#v", decoded.answers)
	}
}

func TestDecodeDNSRejectsCNAMENameCrossingRDataBoundary(t *testing.T) {
	message := testDNSResponseWithShortCNAMERData(0x7714, "query.example.test", "198.51.100.77")
	decoded, err := decodeDNSMessage(message)
	if err != nil {
		t.Fatalf("outer DNS message should remain structurally parseable: %v", err)
	}
	for _, answer := range decoded.answers {
		if answer.Type == "CNAME" {
			t.Fatalf("malformed CNAME escaped its RDLENGTH and was accepted: %#v", answer)
		}
	}
	observer := newDNSObserver(t.TempDir(), "", 3600, nil)
	observer.processAnswers("192.0.2.10", "query.example.test", "A", decoded.answers, 1_800_000_000)
	if len(observer.entries) != 0 {
		t.Fatalf("malformed CNAME caused an unrelated A record to be learned: %#v", observer.entries)
	}
}

func testDNSAAAAResponse(id uint16, name, address string, ttl uint32) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], id)
	binary.BigEndian.PutUint16(message[2:4], 0x8180)
	binary.BigEndian.PutUint16(message[4:6], 1)
	binary.BigEndian.PutUint16(message[6:8], 1)
	message = append(message, testDNSName(name)...)
	question := make([]byte, 4)
	binary.BigEndian.PutUint16(question[0:2], 28)
	binary.BigEndian.PutUint16(question[2:4], 1)
	message = append(message, question...)
	message = append(message, 0xc0, 0x0c, 0, 28, 0, 1)
	rr := make([]byte, 6)
	binary.BigEndian.PutUint32(rr[0:4], ttl)
	binary.BigEndian.PutUint16(rr[4:6], 16)
	message = append(message, rr...)
	ip := netip.MustParseAddr(address).As16()
	return append(message, ip[:]...)
}

func testDNSSVCBResponse(id uint16, name string, priority uint16, target string, params []byte) []byte {
	message := make([]byte, 12)
	binary.BigEndian.PutUint16(message[0:2], id)
	binary.BigEndian.PutUint16(message[2:4], 0x8180)
	binary.BigEndian.PutUint16(message[4:6], 1)
	binary.BigEndian.PutUint16(message[6:8], 1)
	message = append(message, testDNSName(name)...)
	question := make([]byte, 4)
	binary.BigEndian.PutUint16(question[0:2], 65)
	binary.BigEndian.PutUint16(question[2:4], 1)
	message = append(message, question...)
	message = append(message, 0xc0, 0x0c, 0, 65, 0, 1)
	rdata := make([]byte, 2)
	binary.BigEndian.PutUint16(rdata, priority)
	rdata = append(rdata, testDNSName(target)...)
	rdata = append(rdata, params...)
	rr := make([]byte, 6)
	binary.BigEndian.PutUint32(rr[0:4], 120)
	binary.BigEndian.PutUint16(rr[4:6], uint16(len(rdata)))
	message = append(message, rr...)
	return append(message, rdata...)
}

func TestDNSPendingCacheEvictionMatchesBusyBoxAWKAndRefreshDoesNotEvict(t *testing.T) {
	dir := t.TempDir()
	o := newDNSObserver(dir, filepath.Join(dir, "missing-rules"), 3600, nil)
	now := time.Unix(1_800_000_000, 0)
	const initial = dnsMaxPending
	client, server := "192.0.2.10", "192.0.2.1"
	const sourcePortBase = 30000

	var source strings.Builder
	for i := 0; i < initial; i++ {
		port := uint16(sourcePortBase + i)
		id := uint16(i)
		query := testDNSQuery(id, fmt.Sprintf("host-%d.example.test", i), 1)
		o.processDNSMessage(client, server, port, 53, "udp", query, now)
		fmt.Fprintf(&source, "%s\t%d\n", dnsAWKPendingKey("udp", client, port, id), now.Unix())
	}
	if len(o.pending) != initial {
		t.Fatalf("pending DNS requests=%d want %d", len(o.pending), initial)
	}

	// A retransmitted query updates the existing req_time value. It must not
	// consume a second slot or evict an unrelated pending request at capacity.
	updatedPort, updatedID := uint16(sourcePortBase), uint16(0)
	updatedQuery := testDNSQuery(updatedID, "refreshed.example.test", 1)
	updateAt := now.Add(time.Second)
	o.processDNSMessage(client, server, updatedPort, 53, "udp", updatedQuery, updateAt)
	if len(o.pending) != initial {
		t.Fatalf("retransmission changed pending cache size to %d", len(o.pending))
	}
	updatedGoKey := dnsPendingKey("udp", client, updatedPort, updatedID)
	if got := o.pending[updatedGoKey].Name; got != "refreshed.example.test" {
		t.Fatalf("retransmission did not replace queued query name: %q", got)
	}

	extraPort, extraID := uint16(sourcePortBase+initial), uint16(60000)
	extraQuery := testDNSQuery(extraID, "new.example.test", 1)
	extraAWKKey := dnsAWKPendingKey("udp", client, extraPort, extraID)
	awkFile := filepath.Join(dir, "req-time.tsv")
	if err := os.WriteFile(awkFile, []byte(source.String()), 0600); err != nil {
		t.Fatal(err)
	}
	updateAWKKey := dnsAWKPendingKey("udp", client, updatedPort, updatedID)
	awkProgram := `BEGIN {
  while ((getline line < MAP) > 0) {
    split(line, f, "\t")
    req_time[f[1]] = f[2] + 0
    nreq++
  }
  close(MAP)
  req_time[UPDATE] = UPDATED
  extra = EXTRA
  if (!(extra in req_time)) {
    if (nreq >= 4096) {
      oldest = 0
      for (victim in req_time) if (oldest == 0 || req_time[victim] < oldest) oldest = req_time[victim]
      for (victim in req_time) if (req_time[victim] == oldest) { delete req_time[victim]; nreq--; break }
    }
    nreq++
  }
  req_time[extra] = UPDATED
  printf "V\t%s\n", victim
}`
	cmd := referenceAWKCommand(t, "-v", "MAP="+awkFile,
		"-v", "UPDATE="+updateAWKKey,
		"-v", "UPDATED="+fmt.Sprint(updateAt.Unix()),
		"-v", "EXTRA="+extraAWKKey, awkProgram)
	wantBytes, err := cmd.Output()
	if err != nil {
		t.Fatalf("run BusyBox AWK pending-cache reference: %v", err)
	}
	wantRows := strings.Split(strings.TrimSpace(string(wantBytes)), "\n")
	if len(wantRows) != 1 || !strings.HasPrefix(wantRows[0], "V\t") {
		t.Fatalf("unexpected AWK pending victim output %q", wantRows)
	}
	wantVictim := strings.TrimPrefix(wantRows[0], "V\t")

	o.processDNSMessage(client, server, extraPort, 53, "udp", extraQuery, updateAt)
	if len(o.pending) != initial {
		t.Fatalf("new query at capacity left %d pending entries, want %d", len(o.pending), initial)
	}
	for i := 0; i < initial; i++ {
		port, id := uint16(sourcePortBase+i), uint16(i)
		goKey := dnsPendingKey("udp", client, port, id)
		awkKey := dnsAWKPendingKey("udp", client, port, id)
		_, exists := o.pending[goKey]
		if awkKey == wantVictim && exists {
			t.Fatalf("Go pending cache retained BusyBox victim %q", wantVictim)
		}
		if awkKey != wantVictim && !exists {
			t.Fatalf("Go pending cache lost non-victim %q (BusyBox victim=%q)", awkKey, wantVictim)
		}
	}
	if _, exists := o.pending[dnsPendingKey("udp", client, extraPort, extraID)]; !exists {
		t.Fatal("new pending DNS request was not retained")
	}
}

func TestDecodeDNSWireMessageWithCompressedAnswer(t *testing.T) {
	message := testDNSAResponse(0x1234, "example.test", "203.0.113.7", 300)
	decoded, err := decodeDNSMessage(message)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.id != 0x1234 || !decoded.response || decoded.question.name != "example.test" || decoded.question.typeName != "A" {
		t.Fatalf("unexpected DNS header/question: %#v", decoded)
	}
	if len(decoded.answers) != 1 || decoded.answers[0].Owner != "example.test" || decoded.answers[0].Type != "A" || decoded.answers[0].Value != "203.0.113.7" || decoded.answers[0].TTL != 300 {
		t.Fatalf("unexpected DNS answer: %#v", decoded.answers)
	}
}

func TestNativeDNSQueryResponseProducesClientScopedMap(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.MkdirAll(out, 0700); err != nil {
		t.Fatal(err)
	}
	o := newDNSObserver(out, filepath.Join(dir, "rules"), 48*3600, []string{"category-porn"})
	now := time.Unix(1_700_000_000, 0)
	query := testDNSQuery(0x4321, "cdn.example.test", 1)
	response := testDNSAResponse(0x4321, "cdn.example.test", "198.51.100.9", 180)
	dnsTCP := newDNSTCPAssembler()
	queryPacket, ok := parseNetworkPacket(makeIPv4UDP("192.168.1.22", "192.168.1.1", 53000, 53, query))
	if !ok {
		t.Fatal("DNS query IP packet did not decode")
	}
	responsePacket, ok := parseNetworkPacket(makeIPv4UDP("192.168.1.1", "192.168.1.22", 53, 53000, response))
	if !ok {
		t.Fatal("DNS response IP packet did not decode")
	}
	processNativeCapturePacket(o, newSNIReader(out, time.Hour), dnsTCP, queryPacket, now, nil, nil, true)
	processNativeCapturePacket(o, newSNIReader(out, time.Hour), dnsTCP, responsePacket, now.Add(20*time.Millisecond), nil, nil, true)
	if err := o.flush(now.Add(time.Second).Unix(), true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, "dns.map"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "192.168.1.22\t198.51.100.9\tcdn.example.test") {
		t.Fatalf("DNS mapping not written: %s", data)
	}
}

func TestNativeDNSIPv6QueryResponseProducesClientScopedMap(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.MkdirAll(out, 0700); err != nil {
		t.Fatal(err)
	}
	o := newDNSObserver(out, filepath.Join(dir, "rules"), 48*3600, nil)
	now := time.Unix(1_700_000_000, 0)
	query := testDNSQuery(0x7788, "v6.example.test", 28)
	response := testDNSAAAAResponse(0x7788, "v6.example.test", "2001:db8:abcd::9", 240)
	queryPacket, ok := parseNetworkPacket(makeIPv6UDP("2001:db8:1::22", "2001:db8:1::1", 53000, 53, query))
	if !ok {
		t.Fatal("IPv6 DNS query packet did not decode")
	}
	responsePacket, ok := parseNetworkPacket(makeIPv6UDP("2001:db8:1::1", "2001:db8:1::22", 53, 53000, response))
	if !ok {
		t.Fatal("IPv6 DNS response packet did not decode")
	}
	dnsTCP := newDNSTCPAssembler()
	sni := newSNIReader(out, time.Hour)
	processNativeCapturePacket(o, sni, dnsTCP, queryPacket, now, nil, nil, true)
	processNativeCapturePacket(o, sni, dnsTCP, responsePacket, now.Add(time.Millisecond), nil, nil, true)
	if err := o.flush(now.Add(time.Second).Unix(), true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, "dns.map"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), canonicalIP("2001:db8:1::22")+"\t"+canonicalIP("2001:db8:abcd::9")+"\tv6.example.test") {
		t.Fatalf("IPv6 DNS mapping not written: %s", data)
	}
}

func TestNativeDNSFromReassembledIPFragmentsProducesClientScopedMap(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.MkdirAll(out, 0700); err != nil {
		t.Fatal(err)
	}
	o := newDNSObserver(out, filepath.Join(dir, "rules"), 48*3600, nil)
	dnsTCP := newDNSTCPAssembler()
	ipFragments := newIPFragmentReassembler()
	sni := newSNIReader(out, time.Hour)
	now := time.Unix(1_700_000_075, 0)
	query := testDNSQuery(0x77a1, "reassembled.example.test", 1)
	response := testDNSAResponse(0x77a1, "reassembled.example.test", "198.51.100.101", 180)
	queryRaw := makeIPv4UDP("192.0.2.22", "192.0.2.1", 53000, 53, query)
	responseRaw := makeIPv4UDP("192.0.2.1", "192.0.2.22", 53, 53000, response)
	queryFirst := makeIPv4Fragment(queryRaw, 0, 16, true)
	queryLast := makeIPv4Fragment(queryRaw, 16, len(queryRaw)-20-16, false)
	responseFirst := makeIPv4Fragment(responseRaw, 0, 16, true)
	responseLast := makeIPv4Fragment(responseRaw, 16, len(responseRaw)-20-16, false)

	for _, packet := range []struct {
		raw []byte
		at  time.Time
	}{
		{queryLast, now},
		{responseFirst, now.Add(time.Millisecond)},
		{queryFirst, now.Add(2 * time.Millisecond)},
		{responseLast, now.Add(3 * time.Millisecond)},
	} {
		decoded, ok := ipFragments.process("br-lan", packet.raw, packet.at)
		if !ok {
			continue
		}
		processNativeCapturePacket(o, sni, dnsTCP, decoded, packet.at, nil, nil, false)
	}
	if err := o.flush(now.Add(time.Second).Unix(), true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, "dns.map"))
	if err != nil {
		t.Fatal(err)
	}
	want := "192.0.2.22\t198.51.100.101\treassembled.example.test"
	if !strings.Contains(string(data), want) {
		t.Fatalf("fragment-reassembled DNS mapping missing %q: %s", want, data)
	}
}

func TestNativeDNSOverTCPFromReassembledIPv4Fragments(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.MkdirAll(out, 0700); err != nil {
		t.Fatal(err)
	}
	o := newDNSObserver(out, filepath.Join(dir, "rules"), 48*3600, nil)
	dnsTCP := newDNSTCPAssembler()
	ipFragments := newIPFragmentReassembler()
	sni := newSNIReader(out, time.Hour)
	now := time.Unix(1_700_000_080, 0)
	query := testDNSQuery(0x77a2, "fragmented-tcp.example.test", 1)
	response := testDNSAResponse(0x77a2, "fragmented-tcp.example.test", "198.51.100.102", 180)
	frame := func(message []byte) []byte {
		out := make([]byte, 2, len(message)+2)
		binary.BigEndian.PutUint16(out, uint16(len(message)))
		return append(out, message...)
	}
	queryRaw := makeIPv4TCP("192.0.2.23", "192.0.2.1", 55000, 53, 100, frame(query))
	responseRaw := makeIPv4TCP("192.0.2.1", "192.0.2.23", 53, 55000, 900, frame(response))
	fragmentTCP := func(raw []byte) [][]byte {
		firstLen := 24 // TCP header plus four bytes; a valid non-final fragment size.
		return [][]byte{
			makeIPv4Fragment(raw, 0, firstLen, true),
			makeIPv4Fragment(raw, firstLen, len(raw)-20-firstLen, false),
		}
	}
	queryFragments := fragmentTCP(queryRaw)
	responseFragments := fragmentTCP(responseRaw)
	for _, packet := range []struct {
		raw []byte
		at  time.Time
	}{
		{queryFragments[1], now},
		{queryFragments[0], now.Add(time.Millisecond)},
		{responseFragments[0], now.Add(2 * time.Millisecond)},
		{responseFragments[1], now.Add(3 * time.Millisecond)},
	} {
		decoded, ok := ipFragments.process("br-lan", packet.raw, packet.at)
		if !ok {
			continue
		}
		processNativeCapturePacket(o, sni, dnsTCP, decoded, packet.at, nil, nil, false)
	}
	if err := o.flush(now.Add(time.Second).Unix(), true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, "dns.map"))
	if err != nil {
		t.Fatal(err)
	}
	want := "192.0.2.23\t198.51.100.102\tfragmented-tcp.example.test"
	if !strings.Contains(string(data), want) {
		t.Fatalf("fragment-reassembled TCP DNS mapping missing %q: %s", want, data)
	}
}

func TestNativeDNSIPv6AtomicFragmentProducesClientScopedMap(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.MkdirAll(out, 0700); err != nil {
		t.Fatal(err)
	}
	o := newDNSObserver(out, filepath.Join(dir, "rules"), 48*3600, nil)
	now := time.Unix(1_700_000_050, 0)
	query := testDNSQuery(0x7799, "atomic.example.test", 1)
	response := testDNSAResponse(0x7799, "atomic.example.test", "198.51.100.99", 180)
	queryRaw := addIPv6FragmentHeader(makeIPv6UDP("2001:db8:1::22", "2001:db8:1::1", 53000, 53, query), 0)
	responseRaw := addIPv6FragmentHeader(makeIPv6UDP("2001:db8:1::1", "2001:db8:1::22", 53, 53000, response), 0)
	queryPacket, ok := parseNetworkPacket(queryRaw)
	if !ok {
		t.Fatal("IPv6 atomic-fragment DNS query did not decode")
	}
	responsePacket, ok := parseNetworkPacket(responseRaw)
	if !ok {
		t.Fatal("IPv6 atomic-fragment DNS response did not decode")
	}
	sni := newSNIReader(out, time.Hour)
	processNativeCapturePacket(o, sni, newDNSTCPAssembler(), queryPacket, now, nil, nil, true)
	processNativeCapturePacket(o, sni, newDNSTCPAssembler(), responsePacket, now.Add(time.Millisecond), nil, nil, true)
	if err := o.flush(now.Add(time.Second).Unix(), true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, "dns.map"))
	if err != nil {
		t.Fatal(err)
	}
	want := canonicalIP("2001:db8:1::22") + "\t198.51.100.99\tatomic.example.test"
	if !strings.Contains(string(data), want) {
		t.Fatalf("atomic-fragment DNS mapping missing %q: %s", want, data)
	}
}

func TestDecodeDNSHTTPSServiceBindingAddressHints(t *testing.T) {
	params := make([]byte, 4)
	binary.BigEndian.PutUint16(params[0:2], 4) // ipv4hint
	binary.BigEndian.PutUint16(params[2:4], 4)
	ipv4 := netip.MustParseAddr("198.51.100.44").As4()
	params = append(params, ipv4[:]...)
	ipv6 := netip.MustParseAddr("2001:db8::44").As16()
	param6 := make([]byte, 4)
	binary.BigEndian.PutUint16(param6[0:2], 6) // ipv6hint
	binary.BigEndian.PutUint16(param6[2:4], 16)
	params = append(params, param6...)
	params = append(params, ipv6[:]...)

	decoded, err := decodeDNSMessage(testDNSSVCBResponse(0x3344, "svc.example.test", 1, ".", params))
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]bool)
	for _, answer := range decoded.answers {
		got[answer.Type+"|"+answer.Value] = true
	}
	for _, want := range []string{"HTTPS|198.51.100.44", "HTTPS|" + canonicalIP("2001:db8::44")} {
		if !got[want] {
			t.Errorf("missing HTTPS address hint %q in %#v", want, decoded.answers)
		}
	}
}

func TestDecodeDNSHTTPSRejectsStructurallyMalformedServiceParameters(t *testing.T) {
	tests := []struct {
		name   string
		params []byte
	}{
		{
			name:   "declared value exceeds RDATA",
			params: []byte{0, 4, 0, 5, 198, 51, 100, 44},
		},
		{
			name:   "trailing partial parameter header",
			params: []byte{0, 4, 0, 4, 198, 51, 100, 44, 0},
		},
		{
			name:   "ipv4hint length is not a multiple of four",
			params: []byte{0, 4, 0, 5, 198, 51, 100, 44, 1},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rdata := append([]byte{0, 1}, testDNSName(".")...)
			rdata = append(rdata, tc.params...)
			answers := decodeDNSResource(rdata, "svc.example.test", 65, 120, 0, len(rdata))
			if len(answers) != 0 {
				t.Fatalf("malformed SVCB parameters produced answers: %#v", answers)
			}
		})
	}
}

func TestDecodeDNSHTTPSLegacyAcceptsRepeatedHintKeysAndAliasModeHints(t *testing.T) {
	ipv4a := []byte{198, 51, 100, 44}
	ipv4b := []byte{198, 51, 100, 45}
	params := appendSVCBParam(nil, 4, ipv4a)
	params = appendSVCBParam(params, 4, ipv4b)
	rdata := append([]byte{0, 1}, testDNSName(".")...)
	rdata = append(rdata, params...)
	answers := decodeDNSResource(rdata, "svc.example.test", 65, 120, 0, len(rdata))
	if len(answers) != 2 || answers[0].Value != "198.51.100.44" || answers[1].Value != "198.51.100.45" {
		t.Fatalf("repeated ipv4hint keys did not preserve both values: %#v", answers)
	}

	// The shell parser accepts hint tokens even after an AliasMode target. This
	// is not RFC 9460-valid, but it is part of the compatibility contract.
	rdata = append([]byte{0, 0}, testDNSName("target.example.test")...)
	rdata = append(rdata, appendSVCBParam(nil, 4, ipv4a)...)
	answers = decodeDNSResource(rdata, "svc.example.test", 65, 120, 0, len(rdata))
	if len(answers) != 2 || answers[0].Type != "HTTPS-ALIAS" || answers[1].Type != "HTTPS" || answers[1].Value != "198.51.100.44" {
		t.Fatalf("AliasMode and hint token compatibility differs: %#v", answers)
	}
}

func TestDecodeDNSSVCBAliasMode(t *testing.T) {
	decoded, err := decodeDNSMessage(testDNSSVCBResponse(0x3345, "svc.example.test", 0, "target.example.test", nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.answers) != 1 || decoded.answers[0].Type != "HTTPS-ALIAS" || decoded.answers[0].Value != "target.example.test" {
		t.Fatalf("unexpected HTTPS alias-mode record: %#v", decoded.answers)
	}
}

func TestNativeDNSOverTCPReassemblesLengthPrefixedMessage(t *testing.T) {
	assembler := newDNSTCPAssembler()
	query := testDNSQuery(0x55aa, "tcp.example.test", 28)
	frame := make([]byte, 2, len(query)+2)
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	frame = append(frame, query...)
	now := time.Unix(1_700_000_000, 0)
	first := len(frame) / 2
	packet1, ok := parseNetworkPacket(makeIPv4TCP("192.0.2.10", "192.0.2.53", 55000, 53, 100, frame[:first]))
	if !ok {
		t.Fatal("first TCP segment did not decode")
	}
	packet2, ok := parseNetworkPacket(makeIPv4TCP("192.0.2.10", "192.0.2.53", 55000, 53, 100+uint32(first), frame[first:]))
	if !ok {
		t.Fatal("second TCP segment did not decode")
	}
	if got := assembler.push(packet1, now); len(got) != 0 {
		t.Fatalf("partial message emitted early: %d", len(got))
	}
	got := assembler.push(packet2, now.Add(time.Millisecond))
	if len(got) != 1 || string(got[0]) != string(query) {
		t.Fatalf("TCP DNS messages = %d, payload match=%v", len(got), len(got) == 1 && string(got[0]) == string(query))
	}
}

func TestNativeDNSOverTCPReassemblesOutOfOrderSegments(t *testing.T) {
	assembler := newDNSTCPAssembler()
	query := testDNSQuery(0x7711, "reorder.example.test", 1)
	frame := make([]byte, 2, len(query)+2)
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	frame = append(frame, query...)
	now := time.Unix(1_700_000_100, 0)
	mk := func(seq uint32, payload []byte, flags byte) networkPacket {
		raw := makeIPv4TCP("192.0.2.10", "192.0.2.53", 55000, 53, seq, payload)
		raw[33] = flags
		packet, ok := parseNetworkPacket(raw)
		if !ok {
			t.Fatal("TCP segment did not decode")
		}
		return packet
	}
	first, second := 7, 15
	if got := assembler.push(mk(100, frame[:first], 0x18), now); len(got) != 0 {
		t.Fatalf("first partial segment unexpectedly emitted %d messages", len(got))
	}
	if got := assembler.push(mk(100+uint32(second), frame[second:], 0x18), now.Add(time.Millisecond)); len(got) != 0 {
		t.Fatalf("out-of-order tail unexpectedly emitted %d messages", len(got))
	}
	if len(assembler.streams) != 1 {
		t.Fatalf("out-of-order segment destroyed the stream: %d streams", len(assembler.streams))
	}
	got := assembler.push(mk(100+uint32(first), frame[first:second], 0x18), now.Add(2*time.Millisecond))
	if len(got) != 1 || string(got[0]) != string(query) {
		t.Fatalf("reassembled DNS messages = %d, exact payload=%v", len(got), len(got) == 1 && string(got[0]) == string(query))
	}
}

func TestDNSTCPBufferedOverlapMustMatchNewContiguousBytes(t *testing.T) {
	t.Run("identical overlap drains buffered tail", func(t *testing.T) {
		stream := &dnsTCPStream{next: 100}
		if !queueDNSTCPPayload(stream, 105, []byte{0xaa, 0xbb}) {
			t.Fatal("future segment was not buffered")
		}
		if !queueDNSTCPPayload(stream, 100, []byte{1, 2, 3, 4, 5, 0xaa}) {
			t.Fatal("identical overlap was rejected")
		}
		want := []byte{1, 2, 3, 4, 5, 0xaa, 0xbb}
		if string(stream.data) != string(want) || stream.next != 107 || len(stream.buffered) != 0 {
			t.Fatalf("reassembled stream=%v next=%d buffered=%d, want %v / 107 / 0", stream.data, stream.next, len(stream.buffered), want)
		}
	})
	t.Run("conflicting overlap is rejected", func(t *testing.T) {
		stream := &dnsTCPStream{next: 100}
		if !queueDNSTCPPayload(stream, 105, []byte{0xaa, 0xbb}) {
			t.Fatal("future segment was not buffered")
		}
		if queueDNSTCPPayload(stream, 100, []byte{1, 2, 3, 4, 5, 0xcc}) {
			t.Fatal("conflicting overlap was accepted")
		}
	})
}

func TestNativeDNSOverTCPHandlesOverlapRetransmitAndSequenceWrap(t *testing.T) {
	for _, tc := range []struct {
		name string
		seq  uint32
	}{
		{name: "ordinary", seq: 0x1000},
		{name: "wraparound", seq: 0xfffffffc},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assembler := newDNSTCPAssembler()
			query := testDNSQuery(0x7712, "overlap.example.test", 28)
			frame := make([]byte, 2, len(query)+2)
			binary.BigEndian.PutUint16(frame, uint16(len(query)))
			frame = append(frame, query...)
			now := time.Unix(1_700_000_200, 0)
			mk := func(seq uint32, payload []byte) networkPacket {
				raw := makeIPv4TCP("192.0.2.10", "192.0.2.53", 55001, 53, seq, payload)
				packet, ok := parseNetworkPacket(raw)
				if !ok {
					t.Fatal("TCP segment did not decode")
				}
				return packet
			}
			first := 11
			if got := assembler.push(mk(tc.seq, frame[:first]), now); len(got) != 0 {
				t.Fatalf("partial message unexpectedly emitted %d messages", len(got))
			}
			// A full retransmission already covered by the receive cursor must be ignored.
			if got := assembler.push(mk(tc.seq, frame[:first]), now.Add(time.Millisecond)); len(got) != 0 {
				t.Fatalf("duplicate retransmission emitted %d messages", len(got))
			}
			// This segment begins four bytes before next and extends beyond it.
			got := assembler.push(mk(tc.seq+uint32(first-4), frame[first-4:]), now.Add(2*time.Millisecond))
			if len(got) != 1 || string(got[0]) != string(query) {
				t.Fatalf("overlap reassembly = %d messages, exact payload=%v", len(got), len(got) == 1 && string(got[0]) == string(query))
			}
		})
	}
}

func TestNativeDNSOverTCPSYNRestartFINAndRSTLifecycle(t *testing.T) {
	assembler := newDNSTCPAssembler()
	query := testDNSQuery(0x7713, "lifecycle.example.test", 1)
	frame := make([]byte, 2, len(query)+2)
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	frame = append(frame, query...)
	now := time.Unix(1_700_000_300, 0)
	mk := func(seq uint32, payload []byte, flags byte) networkPacket {
		raw := makeIPv4TCP("192.0.2.10", "192.0.2.53", 55002, 53, seq, payload)
		raw[33] = flags
		packet, ok := parseNetworkPacket(raw)
		if !ok {
			t.Fatal("TCP segment did not decode")
		}
		return packet
	}
	// A SYN consumes one sequence number. A different ISN starts a new stream incarnation.
	assembler.push(mk(100, nil, 0x02), now)
	assembler.push(mk(300, nil, 0x02), now.Add(time.Millisecond))
	if got := assembler.push(mk(301, frame, 0x19), now.Add(2*time.Millisecond)); len(got) != 1 || string(got[0]) != string(query) {
		t.Fatalf("SYN+payload+FIN failed: messages=%d", len(got))
	}
	if stream := assembler.streams["192.0.2.10|55002|192.0.2.53|53"]; stream == nil || !stream.closed {
		t.Fatalf("FIN did not close TCP DNS stream: %+v", stream)
	}
	assembler.push(mk(500, nil, 0x02), now.Add(3*time.Millisecond))
	assembler.push(mk(501, []byte{0, 20, 1, 2}, 0x18), now.Add(4*time.Millisecond))
	if len(assembler.streams) != 1 {
		t.Fatal("expected active stream before RST")
	}
	assembler.push(mk(505, nil, 0x04), now.Add(5*time.Millisecond))
	if len(assembler.streams) != 0 {
		t.Fatal("RST did not release TCP DNS stream")
	}
}

func TestNativeDNSOverTCPRejectsStaleRSTAfterTupleReuse(t *testing.T) {
	assembler := newDNSTCPAssembler()
	now := time.Unix(1_700_000_375, 0)
	mk := func(seq uint32, payload []byte, flags byte) networkPacket {
		t.Helper()
		raw := makeIPv4TCP("192.0.2.10", "192.0.2.53", 55004, 53, seq, payload)
		raw[33] = flags
		packet, ok := parseNetworkPacket(raw)
		if !ok {
			t.Fatal("TCP segment did not decode")
		}
		return packet
	}

	oldQuery := testDNSQuery(0x7715, "old-incarnation.example.test", 1)
	oldFrame := make([]byte, 2, len(oldQuery)+2)
	binary.BigEndian.PutUint16(oldFrame, uint16(len(oldQuery)))
	oldFrame = append(oldFrame, oldQuery...)
	if got := assembler.push(mk(100, nil, 0x02), now); len(got) != 0 {
		t.Fatalf("old SYN emitted %d messages", len(got))
	}
	oldPrefix := oldFrame[:8]
	if got := assembler.push(mk(101, oldPrefix, 0x18), now.Add(time.Millisecond)); len(got) != 0 {
		t.Fatalf("old partial DNS frame emitted %d messages", len(got))
	}
	oldNext := uint32(101 + len(oldPrefix))

	// Reuse the exact same directional 5-tuple with a different ISN. The new
	// SYN must replace all partial state from the old connection incarnation.
	if got := assembler.push(mk(300, nil, 0x02), now.Add(2*time.Millisecond)); len(got) != 0 {
		t.Fatalf("new SYN emitted %d messages", len(got))
	}
	newQuery := testDNSQuery(0x7716, "new-incarnation.example.test", 28)
	newFrame := make([]byte, 2, len(newQuery)+2)
	binary.BigEndian.PutUint16(newFrame, uint16(len(newQuery)))
	newFrame = append(newFrame, newQuery...)
	cut := 11
	if got := assembler.push(mk(301, newFrame[:cut], 0x18), now.Add(3*time.Millisecond)); len(got) != 0 {
		t.Fatalf("new partial DNS frame emitted %d messages", len(got))
	}

	// A delayed reset from the old connection must not destroy the stream
	// created by the newer SYN, even though its 5-tuple is identical.
	if got := assembler.push(mk(oldNext, nil, 0x04), now.Add(4*time.Millisecond)); len(got) != 0 {
		t.Fatalf("stale RST emitted %d DNS messages", len(got))
	}
	stream := assembler.streams["192.0.2.10|55004|192.0.2.53|53"]
	if stream == nil || stream.next != 301+uint32(cut) || string(stream.data) != string(newFrame[:cut]) {
		t.Fatal("stale RST removed or changed the newer TCP incarnation")
	}
	got := assembler.push(mk(301+uint32(cut), newFrame[cut:], 0x18), now.Add(5*time.Millisecond))
	if len(got) != 1 || string(got[0]) != string(newQuery) {
		t.Fatalf("new incarnation DNS frame after stale RST = %d messages, exact payload=%v", len(got), len(got) == 1 && string(got[0]) == string(newQuery))
	}

	// A reset at the current receive sequence is still accepted.
	stream = assembler.streams["192.0.2.10|55004|192.0.2.53|53"]
	if stream == nil {
		t.Fatal("expected new stream to remain active until an in-sequence RST")
	}
	if got := assembler.push(mk(stream.next, nil, 0x04), now.Add(6*time.Millisecond)); len(got) != 0 {
		t.Fatalf("current-sequence RST emitted %d DNS messages", len(got))
	}
	if len(assembler.streams) != 0 {
		t.Fatal("current-sequence RST did not release the active stream")
	}
}

func TestNativeDNSOverTCPRejectsStaleFINAfterTupleReuseAndDefersOutOfOrderFIN(t *testing.T) {
	now := time.Unix(1_700_000_390, 0)
	mk := func(seq uint32, payload []byte, flags byte) networkPacket {
		t.Helper()
		raw := makeIPv4TCP("192.0.2.10", "192.0.2.53", 55005, 53, seq, payload)
		raw[33] = flags
		packet, ok := parseNetworkPacket(raw)
		if !ok {
			t.Fatal("TCP segment did not decode")
		}
		return packet
	}

	t.Run("stale FIN after tuple reuse", func(t *testing.T) {
		assembler := newDNSTCPAssembler()
		oldQuery := testDNSQuery(0x7717, "old-fin.example.test", 1)
		oldFrame := dnsTCPFrame(oldQuery)
		oldPrefix := oldFrame[:9]
		if got := assembler.push(mk(310, nil, 0x02), now); len(got) != 0 {
			t.Fatalf("old SYN emitted %d messages", len(got))
		}
		if got := assembler.push(mk(311, oldPrefix, 0x18), now.Add(time.Millisecond)); len(got) != 0 {
			t.Fatalf("old partial DNS frame emitted %d messages", len(got))
		}
		oldFINSeq := uint32(310 + 1 + len(oldPrefix))

		newQuery := testDNSQuery(0x7718, "new-fin.example.test", 28)
		newFrame := dnsTCPFrame(newQuery)
		cut := 12
		if got := assembler.push(mk(300, nil, 0x02), now.Add(2*time.Millisecond)); len(got) != 0 {
			t.Fatalf("new SYN emitted %d messages", len(got))
		}
		if got := assembler.push(mk(301, newFrame[:cut], 0x18), now.Add(3*time.Millisecond)); len(got) != 0 {
			t.Fatalf("new partial DNS frame emitted %d messages", len(got))
		}
		// The FIN is correctly positioned for the old stream, but it lies
		// ahead of the newer stream's receive cursor. It must not be queued as
		// a future close because that would make an old FIN indistinguishable
		// from a valid out-of-order FIN in the new incarnation.
		if got := assembler.push(mk(oldFINSeq, nil, 0x11), now.Add(4*time.Millisecond)); len(got) != 0 {
			t.Fatalf("stale FIN emitted %d messages", len(got))
		}
		middle := 2 * len(newFrame) / 3
		if middle <= cut || 301+uint32(middle) <= oldFINSeq {
			t.Fatalf("fixture does not cross the stale FIN position before the DNS frame ends: middle=%d fin=%d", middle, oldFINSeq)
		}
		if got := assembler.push(mk(301+uint32(cut), newFrame[cut:middle], 0x18), now.Add(5*time.Millisecond)); len(got) != 0 {
			t.Fatalf("incomplete DNS frame emitted %d messages", len(got))
		}
		stream := assembler.streams["192.0.2.10|55005|192.0.2.53|53"]
		if stream == nil || stream.next != 301+uint32(middle) {
			t.Fatal("stale FIN removed or changed the newer TCP incarnation")
		}
		if got := assembler.push(mk(301+uint32(middle), newFrame[middle:], 0x18), now.Add(6*time.Millisecond)); len(got) != 1 || string(got[0]) != string(newQuery) {
			t.Fatalf("new incarnation DNS frame after stale FIN = %d messages, exact payload=%v", len(got), len(got) == 1 && string(got[0]) == string(newQuery))
		}
	})

	t.Run("out-of-order FIN does not discard data", func(t *testing.T) {
		assembler := newDNSTCPAssembler()
		query := testDNSQuery(0x7719, "deferred-fin.example.test", 1)
		frame := dnsTCPFrame(query)
		first, middle := len(frame)/3, 2*len(frame)/3
		if first == 0 || middle <= first {
			t.Fatal("DNS/TCP frame too short for deferred-FIN fixture")
		}
		if got := assembler.push(mk(700, nil, 0x02), now); len(got) != 0 {
			t.Fatalf("SYN emitted %d messages", len(got))
		}
		if got := assembler.push(mk(701, frame[:first], 0x18), now.Add(time.Millisecond)); len(got) != 0 {
			t.Fatalf("DNS prefix emitted %d messages", len(got))
		}
		// The tail arrives before the missing middle and carries FIN. The
		// payload is useful, but the out-of-order FIN itself is ignored.
		if got := assembler.push(mk(701+uint32(middle), frame[middle:], 0x19), now.Add(2*time.Millisecond)); len(got) != 0 {
			t.Fatalf("out-of-order DNS tail emitted %d messages", len(got))
		}
		key := "192.0.2.10|55005|192.0.2.53|53"
		stream := assembler.streams[key]
		if stream == nil || len(stream.buffered) != 1 {
			t.Fatal("out-of-order FIN discarded the buffered tail")
		}
		got := assembler.push(mk(701+uint32(first), frame[first:middle], 0x18), now.Add(3*time.Millisecond))
		if len(got) != 1 || string(got[0]) != string(query) {
			t.Fatalf("DNS frame after filling FIN gap = %d messages, exact payload=%v", len(got), len(got) == 1 && string(got[0]) == string(query))
		}
		stream = assembler.streams[key]
		if stream == nil || stream.next != 701+uint32(len(frame)) {
			t.Fatal("out-of-order FIN prematurely removed the stream or changed its receive cursor")
		}
		if got := assembler.push(mk(stream.next, nil, 0x11), now.Add(4*time.Millisecond)); len(got) != 0 {
			t.Fatalf("in-sequence FIN emitted %d DNS messages", len(got))
		}
		if stream := assembler.streams[key]; stream == nil || !stream.closed {
			t.Fatalf("in-sequence FIN did not close the stream: %+v", stream)
		}
	})
}

func TestNativeDNSOverTCPRetransmittedSYNPreservesPartialStream(t *testing.T) {
	assembler := newDNSTCPAssembler()
	query := testDNSQuery(0x7714, "syn-retry.example.test", 28)
	frame := make([]byte, 2, len(query)+2)
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	frame = append(frame, query...)
	now := time.Unix(1_700_000_350, 0)
	mk := func(seq uint32, payload []byte, flags byte) networkPacket {
		raw := makeIPv4TCP("192.0.2.10", "192.0.2.53", 55003, 53, seq, payload)
		raw[33] = flags
		packet, ok := parseNetworkPacket(raw)
		if !ok {
			t.Fatal("TCP segment did not decode")
		}
		return packet
	}

	if got := assembler.push(mk(1000, nil, 0x02), now); len(got) != 0 {
		t.Fatalf("initial SYN emitted %d DNS messages", len(got))
	}
	first, middle := len(frame)/3, 2*len(frame)/3
	if got := assembler.push(mk(1001, frame[:first], 0x18), now.Add(time.Millisecond)); len(got) != 0 {
		t.Fatalf("partial DNS frame emitted %d messages", len(got))
	}
	if got := assembler.push(mk(1001+uint32(middle), frame[middle:], 0x18), now.Add(1500*time.Microsecond)); len(got) != 0 {
		t.Fatalf("out-of-order DNS tail emitted %d messages", len(got))
	}
	stream := assembler.streams["192.0.2.10|55003|192.0.2.53|53"]
	if stream == nil || stream.next != 1001+uint32(first) || len(stream.buffered) != 1 {
		t.Fatal("partial stream and out-of-order tail were not retained before SYN retransmission")
	}

	// A byte-identical SYN retry must not reset the receive cursor, data, or reorder queue.
	if got := assembler.push(mk(1000, nil, 0x02), now.Add(2*time.Millisecond)); len(got) != 0 {
		t.Fatalf("retransmitted SYN emitted %d DNS messages", len(got))
	}
	stream = assembler.streams["192.0.2.10|55003|192.0.2.53|53"]
	if stream == nil || stream.next != 1001+uint32(first) || len(stream.data) != first || len(stream.buffered) != 1 {
		t.Fatal("retransmitted SYN reset the partial or out-of-order DNS/TCP stream")
	}
	got := assembler.push(mk(1001+uint32(first), frame[first:middle], 0x18), now.Add(3*time.Millisecond))
	if len(got) != 1 || string(got[0]) != string(query) {
		t.Fatalf("DNS frame after SYN retransmission = %d messages, exact payload=%v", len(got), len(got) == 1 && string(got[0]) == string(query))
	}
	if got := assembler.push(mk(1001, frame[:first], 0x18), now.Add(4*time.Millisecond)); len(got) != 0 {
		t.Fatalf("duplicate payload after completed DNS frame emitted %d messages", len(got))
	}
}

func TestDecodeDNSNameRejectsForwardCompressionPointer(t *testing.T) {
	// The pointer at offset 12 points to offset 14, which is a forward
	// reference. It is not valid DNS compression even though the target bytes
	// happen to encode a syntactically valid name.
	message := []byte{0, 0, 0xc0, 0x0e, 1, 'x', 0}
	if _, _, err := decodeDNSName(message, 2); err == nil {
		t.Fatal("forward DNS compression pointer was accepted")
	}
}

func TestDecodeDNSNameEnforcesRootInclusive255OctetLimit(t *testing.T) {
	// Seven 31-octet labels, then a 28-octet label and a one-octet
	// label produce 255 octets before the root terminator: total 256.
	message := make([]byte, 0, 256)
	for i := 0; i < 7; i++ {
		message = append(message, 31)
		message = append(message, strings.Repeat("a", 31)...)
	}
	message = append(message, 28)
	message = append(message, strings.Repeat("b", 28)...)
	message = append(message, 1, 'c', 0)
	if _, _, err := decodeDNSName(message, 0); err == nil {
		t.Fatal("DNS name whose wire length includes a 256th root octet was accepted")
	}
}

func TestDNSLegacyClassTokenMatchesTcpdumpClassMnemonics(t *testing.T) {
	for _, tc := range []struct {
		class uint16
		want  string
	}{
		{2, "cs"},
		{3, "ch"},
		{4, "hs"},
		{254, "none"},
		{255, "any"},
		{65280, "class65280"},
	} {
		if got := dnsLegacyClassToken(tc.class); got != tc.want {
			t.Errorf("dnsLegacyClassToken(%d) = %q, want %q", tc.class, got, tc.want)
		}
	}
}

func TestNativeDNSOverTCPFINRetransmissionsAndBidirectionalClose(t *testing.T) {
	now := time.Unix(1_700_000_500, 0)
	mk := func(src, dst string, srcPort, dstPort uint16, seq uint32, payload []byte, flags byte) networkPacket {
		t.Helper()
		raw := makeIPv4TCP(src, dst, srcPort, dstPort, seq, payload)
		raw[33] = flags
		packet, ok := parseNetworkPacket(raw)
		if !ok {
			t.Fatal("TCP segment did not decode")
		}
		return packet
	}

	t.Run("FIN with payload retransmission is suppressed until tuple reuse", func(t *testing.T) {
		assembler := newDNSTCPAssembler()
		key := "192.0.2.10|55006|192.0.2.53|53"
		query := testDNSQuery(0x7720, "fin-retransmit.example.test", 1)
		frame := dnsTCPFrame(query)
		const oldISN = uint32(1000)
		if got := assembler.push(mk("192.0.2.10", "192.0.2.53", 55006, 53, oldISN, nil, 0x02), now); len(got) != 0 {
			t.Fatalf("initial SYN emitted %d messages", len(got))
		}
		finPacket := mk("192.0.2.10", "192.0.2.53", 55006, 53, oldISN+1, frame, 0x19)
		got := assembler.push(finPacket, now.Add(time.Millisecond))
		if len(got) != 1 || string(got[0]) != string(query) {
			t.Fatalf("FIN+payload DNS result = %d messages, exact=%v", len(got), len(got) == 1 && string(got[0]) == string(query))
		}
		closed := assembler.streams[key]
		if closed == nil || !closed.closed || len(closed.data) != 0 || len(closed.buffered) != 0 {
			t.Fatalf("closed direction did not retain a bounded tombstone: %+v", closed)
		}
		if got := assembler.push(mk("192.0.2.10", "192.0.2.53", 55006, 53, oldISN, nil, 0x02), now.Add(1500*time.Microsecond)); len(got) != 0 {
			t.Fatalf("same-ISN SYN retry emitted %d messages after FIN", len(got))
		}
		if stream := assembler.streams[key]; stream == nil || !stream.closed {
			t.Fatal("same-ISN SYN retry reopened a FIN-closed incarnation")
		}

		// An identical retransmission must neither recreate a mid-capture
		// stream nor emit the already observed DNS query a second time.
		for i := 0; i < 2; i++ {
			if got := assembler.push(finPacket, now.Add(time.Duration(i+2)*time.Millisecond)); len(got) != 0 {
				t.Fatalf("FIN+payload retransmission %d emitted %d duplicate messages", i+1, len(got))
			}
			if stream := assembler.streams[key]; stream == nil || !stream.closed {
				t.Fatalf("FIN retransmission %d removed the closed-direction tombstone", i+1)
			}
		}
		// A delayed RST must not erase the tombstone before another FIN+payload
		// retransmission arrives.
		if got := assembler.push(mk("192.0.2.10", "192.0.2.53", 55006, 53, oldISN+1+uint32(len(frame)), nil, 0x04), now.Add(4*time.Millisecond)); len(got) != 0 {
			t.Fatalf("post-FIN RST emitted %d messages", len(got))
		}
		if got := assembler.push(finPacket, now.Add(5*time.Millisecond)); len(got) != 0 {
			t.Fatalf("FIN+payload after delayed RST emitted %d duplicate messages", len(got))
		}

		// A different SYN sequence is the reliable indication that this tuple
		// has been reused and must replace the old tombstone.
		const newISN = uint32(2000)
		if got := assembler.push(mk("192.0.2.10", "192.0.2.53", 55006, 53, newISN, nil, 0x02), now.Add(6*time.Millisecond)); len(got) != 0 {
			t.Fatalf("new-incarnation SYN emitted %d messages", len(got))
		}
		if stream := assembler.streams[key]; stream == nil || stream.closed || stream.synSeq != newISN {
			t.Fatalf("new SYN did not replace FIN tombstone: %+v", stream)
		}
		newQuery := testDNSQuery(0x7721, "fin-retransmit-new.example.test", 1)
		if got := assembler.push(mk("192.0.2.10", "192.0.2.53", 55006, 53, newISN+1, dnsTCPFrame(newQuery), 0x19), now.Add(7*time.Millisecond)); len(got) != 1 || string(got[0]) != string(newQuery) {
			t.Fatalf("new tuple incarnation DNS result = %d messages, exact=%v", len(got), len(got) == 1 && string(got[0]) == string(newQuery))
		}
	})

	t.Run("simultaneous FIN closes independent directions", func(t *testing.T) {
		assembler := newDNSTCPAssembler()
		client, server := "192.0.2.20", "198.51.100.53"
		const clientPort, serverPort = uint16(55007), uint16(53)
		const clientISN, serverISN = uint32(3000), uint32(9000)
		forwardKey := "192.0.2.20|55007|198.51.100.53|53"
		reverseKey := "198.51.100.53|53|192.0.2.20|55007"

		if got := assembler.push(mk(client, server, clientPort, serverPort, clientISN, nil, 0x02), now); len(got) != 0 {
			t.Fatalf("client SYN emitted %d messages", len(got))
		}
		if got := assembler.push(mk(server, client, serverPort, clientPort, serverISN, nil, 0x12), now.Add(time.Microsecond)); len(got) != 0 {
			t.Fatalf("server SYN+ACK emitted %d messages", len(got))
		}
		query := testDNSQuery(0x7722, "simultaneous-fin.example.test", 1)
		response := testDNSResponseRCode(0x7722, "simultaneous-fin.example.test", 0)
		if got := assembler.push(mk(client, server, clientPort, serverPort, clientISN+1, dnsTCPFrame(query), 0x19), now.Add(time.Millisecond)); len(got) != 1 || string(got[0]) != string(query) {
			t.Fatalf("client FIN+query = %d messages, exact=%v", len(got), len(got) == 1 && string(got[0]) == string(query))
		}
		if stream := assembler.streams[forwardKey]; stream == nil || !stream.closed {
			t.Fatalf("client direction did not close: %+v", stream)
		}
		if stream := assembler.streams[reverseKey]; stream == nil || stream.closed {
			t.Fatalf("client FIN unexpectedly closed the reverse direction: %+v", stream)
		}
		if got := assembler.push(mk(server, client, serverPort, clientPort, serverISN+1, dnsTCPFrame(response), 0x19), now.Add(time.Millisecond)); len(got) != 1 || string(got[0]) != string(response) {
			t.Fatalf("server FIN+response = %d messages, exact=%v", len(got), len(got) == 1 && string(got[0]) == string(response))
		}
		for _, key := range []string{forwardKey, reverseKey} {
			if stream := assembler.streams[key]; stream == nil || !stream.closed {
				t.Fatalf("simultaneous close left direction %q active: %+v", key, stream)
			}
		}
		// Duplicate FINs from each direction are harmless and preserve both
		// tombstones independently.
		if got := assembler.push(mk(client, server, clientPort, serverPort, clientISN+1, dnsTCPFrame(query), 0x19), now.Add(2*time.Millisecond)); len(got) != 0 {
			t.Fatalf("client FIN retransmission emitted %d messages", len(got))
		}
		if got := assembler.push(mk(server, client, serverPort, clientPort, serverISN+1, dnsTCPFrame(response), 0x19), now.Add(2*time.Millisecond)); len(got) != 0 {
			t.Fatalf("server FIN retransmission emitted %d messages", len(got))
		}
	})

	t.Run("closed tombstone expires on idle cleanup", func(t *testing.T) {
		assembler := newDNSTCPAssembler()
		key := "192.0.2.10|55008|192.0.2.53|53"
		if got := assembler.push(mk("192.0.2.10", "192.0.2.53", 55008, 53, 4000, nil, 0x02), now); len(got) != 0 {
			t.Fatalf("SYN emitted %d messages", len(got))
		}
		query := testDNSQuery(0x7723, "fin-tombstone-expiry.example.test", 1)
		if got := assembler.push(mk("192.0.2.10", "192.0.2.53", 55008, 53, 4001, dnsTCPFrame(query), 0x19), now.Add(time.Millisecond)); len(got) != 1 {
			t.Fatalf("FIN+query emitted %d messages", len(got))
		}
		assembler.clean(now.Add(31 * time.Second))
		if _, ok := assembler.streams[key]; ok {
			t.Fatal("closed tombstone survived the existing 30-second idle cleanup")
		}
	})
}

func TestDNSTCPCapacityEvictsTombstonesBeforeActiveStreams(t *testing.T) {
	base := time.Unix(1_700_000_700, 0)
	newPacket := func() networkPacket {
		t.Helper()
		raw := makeIPv4TCP("192.0.2.250", "198.51.100.53", 55250, 53, 100, []byte{0, 20})
		packet, ok := parseNetworkPacket(raw)
		if !ok {
			t.Fatal("new-flow TCP packet did not decode")
		}
		return packet
	}

	t.Run("oldest tombstone is evicted before older active stream", func(t *testing.T) {
		assembler := newDNSTCPAssembler()
		for i := 0; i < dnsTCPMaxStreams-1; i++ {
			key := fmt.Sprintf("active-%03d", i)
			assembler.streams[key] = &dnsTCPStream{
				next: uint32(i + 1),
				last: base.Add(time.Duration(i) * time.Millisecond),
				data: []byte{0, 20},
			}
		}
		tombstoneKey := "recent-closed-tombstone"
		assembler.streams[tombstoneKey] = &dnsTCPStream{
			closed: true,
			last:   base.Add(time.Hour),
		}
		if len(assembler.streams) != dnsTCPMaxStreams {
			t.Fatalf("fixture has %d streams, want capacity %d", len(assembler.streams), dnsTCPMaxStreams)
		}

		assembler.push(newPacket(), base.Add(2*time.Hour))
		if _, ok := assembler.streams[tombstoneKey]; ok {
			t.Fatal("capacity pressure retained a closed tombstone while evicting an active stream")
		}
		if _, ok := assembler.streams["active-000"]; !ok {
			t.Fatal("oldest active DNS/TCP stream was evicted before the tombstone")
		}
		if len(assembler.streams) != dnsTCPMaxStreams {
			t.Fatalf("stream count after replacement = %d, want %d", len(assembler.streams), dnsTCPMaxStreams)
		}
	})

	t.Run("oldest active stream remains LRU victim when no tombstones exist", func(t *testing.T) {
		assembler := newDNSTCPAssembler()
		for i := 0; i < dnsTCPMaxStreams; i++ {
			key := fmt.Sprintf("active-%03d", i)
			assembler.streams[key] = &dnsTCPStream{
				next: uint32(i + 1),
				last: base.Add(time.Duration(i) * time.Millisecond),
				data: []byte{0, 20},
			}
		}
		assembler.push(newPacket(), base.Add(time.Hour))
		if _, ok := assembler.streams["active-000"]; ok {
			t.Fatal("oldest active stream was not evicted when no tombstones existed")
		}
		if len(assembler.streams) != dnsTCPMaxStreams {
			t.Fatalf("stream count after replacement = %d, want %d", len(assembler.streams), dnsTCPMaxStreams)
		}
	})
}
