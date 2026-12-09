package traffic

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const netifyLocalSocketMaxLine = 1 << 20

type netifyLocalSocketRequest struct {
	Command string              `json:"command"`
	Groups  map[string][]string `json:"groups,omitempty"`
}

type netifyLocalSocketResponse struct {
	OK            bool                                `json:"ok"`
	Error         string                              `json:"error,omitempty"`
	Status        *NetifyAgentStatusEvent             `json:"status,omitempty"`
	Flows         []NetifyFlowEvent                   `json:"flows,omitempty"`
	AddressGroups map[string]netifyAddressGroupExport `json:"address_groups,omitempty"`
}

type netifyAddressGroupExport struct {
	IPs  []string `json:"ips,omitempty"`
	MACs []string `json:"macs,omitempty"`
}

// NetifyLocalSocketServer exposes a Netify-style Unix domain socket endpoint
// supporting status/flow queries, runtime address-group updates, configuration
// reloads, and streaming NDJSON flow/purge/status events.
type NetifyLocalSocketServer struct {
	path        string
	socketInfo  os.FileInfo
	agg         *Aggregator
	listener    net.Listener
	mu          sync.Mutex
	subscribers map[net.Conn]chan []byte
	connections map[net.Conn]struct{}
	done        chan struct{}
	wg          sync.WaitGroup
	closeOnce   sync.Once
}

// netifyLocalSocketPathMu serializes socket-path replacement and owner-checked
// cleanup within this process. The FileInfo identity additionally prevents an
// older listener generation from unlinking a newer generation's socket.
var netifyLocalSocketPathMu sync.Mutex

func StartNetifyLocalSocketServer(path string, agg *Aggregator) (*NetifyLocalSocketServer, error) {
	netifyLocalSocketPathMu.Lock()
	defer netifyLocalSocketPathMu.Unlock()
	if path == "" || agg == nil {
		return nil, fmt.Errorf("socket path and aggregator must be non-empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, fmt.Errorf("prepare Netify local socket dir: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to replace non-socket path %q", path)
		}
		if removeErr := os.Remove(path); removeErr != nil {
			return nil, fmt.Errorf("remove stale Netify local socket %q: %w", path, removeErr)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen on Netify local socket %q: %w", path, err)
	}
	unixListener, ok := listener.(*net.UnixListener)
	if !ok {
		_ = listener.Close()
		return nil, fmt.Errorf("Netify local socket %q did not create a Unix listener", path)
	}
	// net.Listen's UnixListener unlinks its path automatically on Close. Disable
	// that behavior so an old generation cannot remove a newer listener's path.
	// Close below performs an explicit FileInfo ownership check before unlinking.
	unixListener.SetUnlinkOnClose(false)
	_ = os.Chmod(path, 0600)
	socketInfo, err := os.Lstat(path)
	if err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("inspect Netify local socket %q: %w", path, err)
	}
	if socketInfo.Mode()&os.ModeSocket == 0 {
		_ = listener.Close()
		return nil, fmt.Errorf("Netify local socket path %q was replaced during startup", path)
	}
	s := &NetifyLocalSocketServer{
		path:        path,
		socketInfo:  socketInfo,
		agg:         agg,
		listener:    listener,
		subscribers: make(map[net.Conn]chan []byte), connections: make(map[net.Conn]struct{}),
		done: make(chan struct{}),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

func (s *NetifyLocalSocketServer) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		if s.listener != nil {
			err = s.listener.Close()
		}
		s.mu.Lock()
		for conn, ch := range s.subscribers {
			close(ch)
			delete(s.subscribers, conn)
		}
		// Every accepted connection is tracked, not only streaming subscribers.
		// A client may keep a command connection open after receiving a response;
		// close it here so handleConn cannot hold shutdown in wg.Wait forever.
		for conn := range s.connections {
			_ = conn.Close()
			delete(s.connections, conn)
		}
		s.mu.Unlock()
		s.wg.Wait()
		netifyLocalSocketPathMu.Lock()
		if currentInfo, statErr := os.Lstat(s.path); statErr == nil &&
			s.socketInfo != nil && os.SameFile(s.socketInfo, currentInfo) {
			_ = os.Remove(s.path)
		}
		netifyLocalSocketPathMu.Unlock()
	})
	return err
}

func (s *NetifyLocalSocketServer) Broadcast(events []NetifyFlowEvent, purges []NetifyFlowPurgeEvent, status NetifyAgentStatusEvent) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if len(s.subscribers) == 0 {
		s.mu.Unlock()
		return
	}
	payload, err := MarshalNetifyEventsNDJSON(events, purges, &status)
	if err != nil || len(payload) == 0 {
		s.mu.Unlock()
		return
	}
	for _, ch := range s.subscribers {
		select {
		case ch <- payload:
		default:
			// The flow list is refreshed on every complete poll, but purge events
			// are one-shot: the aggregator retires their flow state immediately.
			// If a slow subscriber's queue is full, coalesce queued updates rather
			// than dropping a purge that would never be sent again. The coalescer
			// keeps the newest event per digest and the newest status line.
			queued := make([][]byte, 0, len(ch)+1)
			for {
				select {
				case previous := <-ch:
					queued = append(queued, previous)
				default:
					queued = append(queued, payload)
					merged := coalesceNetifyEventPayloads(queued)
					select {
					case ch <- merged:
					default:
						// The stream reader can drain concurrently. If it is not ready
						// immediately, the next poll will retry with another coalesced
						// batch; no channel operation is allowed to block the poll loop.
					}
					queued = nil
					goto subscriberQueued
				}
			}
		subscriberQueued:
		}
	}
	s.mu.Unlock()
}

// coalesceNetifyEventPayloads merges buffered stream batches without losing
// one-shot purges. Flow events are refreshed on every complete poll, so the
// newest event for each digest supersedes older ones. A later flow cancels an
// earlier purge for the same digest, and a later purge cancels an earlier
// flow. Raw JSON lines are retained to preserve forward-compatible fields.
func coalesceNetifyEventPayloads(payloads [][]byte) []byte {
	flows := make(map[string][]byte)
	purges := make(map[string][]byte)
	var status []byte
	var other [][]byte
	for _, payload := range payloads {
		scanner := bufio.NewScanner(strings.NewReader(string(payload)))
		scanner.Buffer(make([]byte, 4096), netifyLocalSocketMaxLine)
		for scanner.Scan() {
			line := append([]byte(nil), scanner.Bytes()...)
			var header struct {
				Type   string `json:"type"`
				Digest string `json:"digest"`
			}
			if err := json.Unmarshal(line, &header); err != nil {
				other = append(other, line)
				continue
			}
			switch header.Type {
			case "flow":
				if header.Digest != "" {
					flows[header.Digest] = line
					delete(purges, header.Digest)
				} else {
					other = append(other, line)
				}
			case "purge":
				if header.Digest != "" {
					delete(flows, header.Digest)
					purges[header.Digest] = line
				} else {
					other = append(other, line)
				}
			case "agent_status":
				status = line
			default:
				other = append(other, line)
			}
		}
		if err := scanner.Err(); err != nil {
			other = append(other, []byte(`{"type":"stream_error","message":"coalescing failed"}`))
		}
	}
	flowKeys := make([]string, 0, len(flows))
	for digest := range flows {
		flowKeys = append(flowKeys, digest)
	}
	sort.Strings(flowKeys)
	purgeKeys := make([]string, 0, len(purges))
	for digest := range purges {
		purgeKeys = append(purgeKeys, digest)
	}
	sort.Strings(purgeKeys)
	var out strings.Builder
	for _, digest := range flowKeys {
		out.Write(flows[digest])
		out.WriteByte('\n')
	}
	for _, digest := range purgeKeys {
		out.Write(purges[digest])
		out.WriteByte('\n')
	}
	for _, line := range other {
		out.Write(line)
		out.WriteByte('\n')
	}
	if len(status) != 0 {
		out.Write(status)
		out.WriteByte('\n')
	}
	return []byte(out.String())
}

func (s *NetifyLocalSocketServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		s.mu.Lock()
		select {
		case <-s.done:
			s.mu.Unlock()
			_ = conn.Close()
			continue
		default:
			s.connections[conn] = struct{}{}
			s.wg.Add(1)
		}
		s.mu.Unlock()
		go s.handleConn(conn)
	}
}

func (s *NetifyLocalSocketServer) handleConn(conn net.Conn) {
	defer s.wg.Done()
	defer conn.Close()
	defer func() {
		s.mu.Lock()
		delete(s.connections, conn)
		s.mu.Unlock()
	}()

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), netifyLocalSocketMaxLine)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req netifyLocalSocketRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			s.writeJSON(conn, netifyLocalSocketResponse{OK: false, Error: "invalid JSON request"})
			continue
		}
		switch strings.ToLower(strings.TrimSpace(req.Command)) {
		case "status":
			status := s.agg.BuildNetifyAgentStatusEvent(time.Now())
			s.writeJSON(conn, netifyLocalSocketResponse{OK: true, Status: &status})
		case "flows":
			s.writeJSON(conn, netifyLocalSocketResponse{OK: true, Flows: s.agg.NetifyFlowEventsSnapshot()})
		case "address_groups_get":
			s.writeJSON(conn, netifyLocalSocketResponse{OK: true, AddressGroups: exportNetifyAddressGroups(s.agg.netifyAddressGroupsSnapshot())})
		case "address_groups_set":
			if err := s.agg.SetNetifyAddressGroups(req.Groups); err != nil {
				s.writeJSON(conn, netifyLocalSocketResponse{OK: false, Error: err.Error()})
				continue
			}
			s.writeJSON(conn, netifyLocalSocketResponse{OK: true, AddressGroups: exportNetifyAddressGroups(s.agg.netifyAddressGroupsSnapshot())})
		case "reload":
			if err := s.agg.ReloadNetifyConfiguration(); err != nil {
				s.writeJSON(conn, netifyLocalSocketResponse{OK: false, Error: err.Error()})
				continue
			}
			s.writeJSON(conn, netifyLocalSocketResponse{OK: true})
		case "subscribe":
			s.streamEvents(conn)
			return
		default:
			s.writeJSON(conn, netifyLocalSocketResponse{OK: false, Error: fmt.Sprintf("unsupported command %q", req.Command)})
		}
	}
}

func (s *NetifyLocalSocketServer) streamEvents(conn net.Conn) {
	ch := make(chan []byte, 16)
	s.mu.Lock()
	select {
	case <-s.done:
		s.mu.Unlock()
		return
	default:
		s.subscribers[conn] = ch
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if existing, ok := s.subscribers[conn]; ok && existing == ch {
			delete(s.subscribers, conn)
			close(ch)
		}
		s.mu.Unlock()
	}()

	now := time.Now()
	status := s.agg.BuildNetifyAgentStatusEvent(now)
	if initial, err := MarshalNetifyEventsNDJSON(s.agg.NetifyFlowEventsSnapshot(), nil, &status); err == nil && len(initial) > 0 {
		if _, writeErr := conn.Write(initial); writeErr != nil {
			return
		}
	}
	for {
		select {
		case <-s.done:
			return
		case payload, ok := <-ch:
			if !ok {
				return
			}
			if _, err := conn.Write(payload); err != nil {
				return
			}
		}
	}
}

func (s *NetifyLocalSocketServer) writeJSON(conn net.Conn, resp netifyLocalSocketResponse) {
	encoded, err := json.Marshal(resp)
	if err != nil {
		return
	}
	encoded = append(encoded, '\n')
	_, _ = conn.Write(encoded)
}

func exportNetifyAddressGroups(groups *netifyAddressGroups) map[string]netifyAddressGroupExport {
	if groups == nil || len(groups.groups) == 0 {
		return map[string]netifyAddressGroupExport{}
	}
	out := make(map[string]netifyAddressGroupExport, len(groups.groups))
	for tag, group := range groups.groups {
		if group == nil {
			continue
		}
		var item netifyAddressGroupExport
		for _, prefix := range group.ips {
			item.IPs = append(item.IPs, prefix.String())
		}
		for mac := range group.macs {
			item.MACs = append(item.MACs, mac)
		}
		sort.Strings(item.IPs)
		sort.Strings(item.MACs)
		out[tag] = item
	}
	return out
}
