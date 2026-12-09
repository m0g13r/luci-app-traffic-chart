package traffic

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNetifyLocalSocketOldGenerationClosePreservesReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netify.sock")
	first, err := StartNetifyLocalSocketServer(path, NewAggregator(Config{}))
	if err != nil {
		t.Fatal(err)
	}
	second, err := StartNetifyLocalSocketServer(path, NewAggregator(Config{}))
	if err != nil {
		_ = first.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = first.Close()
		_ = second.Close()
	})

	firstInfo, err := os.Stat(path)
	if err != nil {
		t.Fatalf("replacement socket missing before old close: %v", err)
	}
	if os.SameFile(first.socketInfo, firstInfo) {
		t.Fatal("second server did not replace the first generation socket path")
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close old generation: %v", err)
	}
	currentInfo, err := os.Stat(path)
	if err != nil {
		t.Fatalf("old generation cleanup removed replacement socket: %v", err)
	}
	if !os.SameFile(firstInfo, currentInfo) {
		t.Fatal("socket path changed unexpectedly after old generation closed")
	}

	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("replacement server is not reachable after old cleanup: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set client deadline: %v", err)
	}
	if _, err := conn.Write([]byte("{\"command\":\"status\"}\n")); err != nil {
		t.Fatalf("write status request: %v", err)
	}
	var response netifyLocalSocketResponse
	if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&response); err != nil {
		t.Fatalf("read replacement server status: %v", err)
	}
	if !response.OK || response.Status == nil {
		t.Fatalf("replacement server status response=%+v, want successful status", response)
	}
	_ = conn.Close()

	if err := second.Close(); err != nil {
		t.Fatalf("close replacement generation: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("replacement generation did not remove its own socket path: %v", err)
	}
}

func TestNetifyLocalSocketCloseDoesNotWaitForIdleStatusClient(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netify.sock")
	server, err := StartNetifyLocalSocketServer(path, NewAggregator(Config{}))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		_ = server.Close()
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		_ = server.Close()
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("{\"command\":\"status\"}\n")); err != nil {
		_ = conn.Close()
		_ = server.Close()
		t.Fatalf("write status request: %v", err)
	}
	var response netifyLocalSocketResponse
	if err := json.NewDecoder(conn).Decode(&response); err != nil {
		_ = conn.Close()
		_ = server.Close()
		t.Fatalf("read status response: %v", err)
	}
	if !response.OK || response.Status == nil {
		t.Fatalf("status response=%+v, want successful status", response)
	}

	closed := make(chan error, 1)
	go func() { closed <- server.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("close server: %v", err)
		}
	case <-time.After(time.Second):
		_ = conn.Close()
		select {
		case <-closed:
		case <-time.After(time.Second):
		}
		t.Fatal("Close blocked on an idle status connection")
	}
}

func TestNetifyLocalSocketQueueOverflowRetainsOneTimePurges(t *testing.T) {
	cfg := Config{OutputDir: t.TempDir(), Interval: time.Second, NetifyLocalSocket: "/tmp/netify-overflow.sock"}
	agg := NewAggregator(cfg)
	server := &NetifyLocalSocketServer{
		subscribers: make(map[net.Conn]chan []byte),
		connections: make(map[net.Conn]struct{}),
	}
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	queue := make(chan []byte, 16)
	server.subscribers[client] = queue
	agg.netifySocket = server

	flow, err := parseConntrackFixture("ipv4 2 tcp 6 30 ESTABLISHED src=192.168.1.22 dst=203.0.113.9 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.9 dst=192.168.1.22 sport=443 dport=50000 packets=8 bytes=800")
	if err != nil {
		t.Fatalf("parse test conntrack flow: %v", err)
	}
	start := time.Unix(1_800_000_000, 0)
	agg.Poll([]Flow{flow}, start)
	if _, ok := agg.netifyFirstSeen[flow.Key()]; !ok {
		t.Fatalf("first poll did not register flow; active=%d events=%d", agg.active, len(agg.netifyLastEvents))
	}
	if len(queue) != 1 {
		t.Fatalf("initial active-flow message count=%d, want 1", len(queue))
	}
	<-queue // The subscriber has received the initial flow snapshot.

	// Fill the slow subscriber's bounded queue with ordinary active-flow
	// updates, then make the flow disappear. The aggregator emits its purge
	// only once because it deletes the flow from netifyFirstSeen immediately.
	for i := 1; i <= cap(queue); i++ {
		agg.Poll([]Flow{flow}, start.Add(time.Duration(i)*time.Second))
	}
	if len(queue) != cap(queue) {
		t.Fatalf("queue fill=%d, want %d", len(queue), cap(queue))
	}
	agg.Poll(nil, start.Add(17*time.Second))
	if _, ok := agg.netifyFirstSeen[flow.Key()]; ok {
		t.Fatal("flow was not retired when purge was generated")
	}

	var payloads strings.Builder
	for len(queue) > 0 {
		payload := <-queue
		payloads.Write(payload)
	}
	if !strings.Contains(payloads.String(), `"type":"purge"`) {
		t.Fatalf("one-time purge was lost when the subscriber queue was full; queued data: %s", payloads.String())
	}
}
