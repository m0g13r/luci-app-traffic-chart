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
	agg         *Aggregator
	listener    net.Listener
	mu          sync.Mutex
	subscribers map[net.Conn]chan []byte
	done        chan struct{}
	wg          sync.WaitGroup
	closeOnce   sync.Once
}

func StartNetifyLocalSocketServer(path string, agg *Aggregator) (*NetifyLocalSocketServer, error) {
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
	_ = os.Chmod(path, 0600)
	s := &NetifyLocalSocketServer{
		path:        path,
		agg:         agg,
		listener:    listener,
		subscribers: make(map[net.Conn]chan []byte),
		done:        make(chan struct{}),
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
			_ = conn.Close()
			delete(s.subscribers, conn)
		}
		s.mu.Unlock()
		s.wg.Wait()
		_ = os.Remove(s.path)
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
			// Drop oldest queued chunk or skip if slow subscriber lags.
		}
	}
	s.mu.Unlock()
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
		s.wg.Add(1)
		go s.handleConn(conn)
	}
}

func (s *NetifyLocalSocketServer) handleConn(conn net.Conn) {
	defer s.wg.Done()
	defer conn.Close()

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
