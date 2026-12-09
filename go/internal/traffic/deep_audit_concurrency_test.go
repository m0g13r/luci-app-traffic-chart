package traffic

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestDeepAuditConcurrentPollResetAndNetifySocketReaders exercises the
// concurrency that exists in the daemon: conntrack aggregation and history
// reset are serialized in the main loop, while capture metadata publication
// and Netify local-socket requests run on independent goroutines.
func TestDeepAuditConcurrentPollResetAndNetifySocketReaders(t *testing.T) {
	dir := t.TempDir()
	groupsDir := filepath.Join(dir, "address-groups.d")
	categoriesDir := filepath.Join(dir, "categories.d")
	if err := os.MkdirAll(groupsDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(categoriesDir, 0700); err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(dir, "netify.sock")
	agg := NewAggregator(Config{
		OutputDir: dir, Interval: time.Second,
		LANPrefixes:            []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		NetifyAddressGroupsDir: groupsDir, NetifyCategoriesDir: categoriesDir,
		NetifyLocalSocket: socketPath,
	})
	store := NewCaptureMetadataStore()
	agg.SetCaptureMetadataStore(store)
	server, err := StartNetifyLocalSocketServer(socketPath, agg)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1_800_000_000, 0)

	// The capture worker publishes immutable generations while the main poll
	// loop reads the pinned generation through CaptureMetadataStore.current().
	captureDone := make(chan struct{})
	go func() {
		defer close(captureDone)
		for i := 1; i <= 500; i++ {
			snapshot := &captureMetadataSnapshot{
				Generation: uint64(i), CaptureMACPublished: true,
				CaptureMACVersion: uint64(i), CaptureMACGeneration: uint64(i),
				CaptureMACs: map[string]string{"192.168.1.22": fmt.Sprintf("02:00:00:00:00:%02x", i%256)},
			}
			store.mu.Lock()
			store.snapshot = snapshot
			store.signature = fmt.Sprintf("generation:%d", i)
			store.mu.Unlock()
		}
	}()

	// The socket worker uses the same server-side handlers as the real Netify
	// consumer. It concurrently requests snapshots and replaces/reloads the
	// immutable configuration generations used by packet attribution.
	socketDone := make(chan error, 1)
	go func() {
		conn, dialErr := net.Dial("unix", socketPath)
		if dialErr != nil {
			socketDone <- dialErr
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		reader := bufio.NewReader(conn)
		commands := []string{
			`{"command":"status"}`,
			`{"command":"flows"}`,
			`{"command":"address_groups_get"}`,
			`{"command":"address_groups_set","groups":{"staff":["192.168.1.22","203.0.113.0/24"]}}`,
			`{"command":"reload"}`,
		}
		for i := 0; i < 80; i++ {
			command := commands[i%len(commands)]
			if _, writeErr := fmt.Fprintln(conn, command); writeErr != nil {
				socketDone <- writeErr
				return
			}
			var response netifyLocalSocketResponse
			if decodeErr := json.NewDecoder(reader).Decode(&response); decodeErr != nil {
				socketDone <- decodeErr
				return
			}
			if !response.OK {
				socketDone <- fmt.Errorf("command %q failed: %s", command, response.Error)
				return
			}
		}
		socketDone <- nil
	}()

	// Poll and reset are deliberately sequential, mirroring main.go's timer
	// loop. Capture publication and Netify requests remain concurrent.
	for i := 0; i < 80; i++ {
		current := flow
		current.Bytes[0] += uint64(i * 100)
		current.Bytes[1] += uint64(i * 80)
		agg.PollWithWiFiAtEpoch([]Flow{current}, nil, false, start.Add(time.Duration(i+1)*time.Second), start.Unix())
		if i > 0 && i%13 == 0 {
			agg.Reset(start.Add(time.Duration(i+1) * time.Second))
			if err := agg.ResetHistoryFiles(); err != nil {
				t.Fatalf("reset history files at poll %d: %v", i, err)
			}
		}
	}
	<-captureDone
	if socketErr := <-socketDone; socketErr != nil {
		t.Fatalf("concurrent Netify socket request: %v", socketErr)
	}
}
