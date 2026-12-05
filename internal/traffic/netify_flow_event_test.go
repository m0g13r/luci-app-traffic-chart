package traffic

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMarshalNetifyEventsNDJSONIncludesSSHAndPurgeMetadata(t *testing.T) {
	events := []NetifyFlowEvent{{
		Type: "flow", Digest: "0123456789abcdef", IPVersion: 4, IPProtocol: 6,
		LocalIP: "192.0.2.10", OtherIP: "198.51.100.22", LocalPort: 51000, OtherPort: 22,
		SSH: &NetifyFlowSSH{
			ClientHASSH: "client-hassh", ServerHASSH: "server-hassh",
			HostKeyType: "ssh-ed25519", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			SignatureAlgorithm: "ssh-ed25519",
		},
	}}
	purges := []NetifyFlowPurgeEvent{{Type: "purge", Digest: "fedcba9876543210", LastSeenAt: 1_800_000_123_456}}
	status := &NetifyAgentStatusEvent{Type: "agent_status", Timestamp: 1_800_000_124, FlowCount: 1}
	payload, err := MarshalNetifyEventsNDJSON(events, purges, status)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(payload)), "\n")
	if len(lines) != 3 {
		t.Fatalf("NDJSON lines=%d, want 3: %q", len(lines), payload)
	}
	var flow map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &flow); err != nil {
		t.Fatal(err)
	}
	ssh, ok := flow["ssh"].(map[string]any)
	if !ok || ssh["host_key_type"] != "ssh-ed25519" || ssh["host_key_sha256"] != events[0].SSH.HostKeySHA256 {
		t.Fatalf("SSH metadata missing from flow event: %#v", flow["ssh"])
	}
	var purge NetifyFlowPurgeEvent
	if err := json.Unmarshal([]byte(lines[1]), &purge); err != nil {
		t.Fatal(err)
	}
	if purge.Type != "purge" || purge.LastSeenAt != purges[0].LastSeenAt {
		t.Fatalf("purge metadata=%#v, want %#v", purge, purges[0])
	}
	var gotStatus NetifyAgentStatusEvent
	if err := json.Unmarshal([]byte(lines[2]), &gotStatus); err != nil {
		t.Fatal(err)
	}
	if gotStatus.Type != "agent_status" || gotStatus.FlowCount != 1 {
		t.Fatalf("status metadata=%#v", gotStatus)
	}
}
