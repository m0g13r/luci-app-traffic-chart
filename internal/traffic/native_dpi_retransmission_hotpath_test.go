package traffic

import (
	"testing"
	"time"
)

func TestNativeDPIRetransmissionFilterStopsAfterAllDetectorsExclude(t *testing.T) {
	reader := newNativeDPIReader("")
	state := &nativeDPIDetectionFlowState{}
	if !reader.hasActiveTCPRetransmissionDetectors(state) {
		t.Fatal("default policy should have active retransmission-sensitive detectors")
	}

	first := extraTCPPacket(50000, 443, []byte("ordinary application payload that matches no detector"))
	reader.detectTCP(first, time.Unix(1, 0), state)
	if reader.hasActiveTCPRetransmissionDetectors(state) {
		t.Fatal("all five detectors should exclude an ordinary payload")
	}

	direction := nativeDPITCPDirection(first)
	before := state.tcpPayloadFingerprintNext[direction]
	second := first
	second.seq++
	second.payload = []byte("a later unrelated payload with a different signature")
	reader.detectTCP(second, time.Unix(2, 0), state)
	if got := state.tcpPayloadFingerprintNext[direction]; got != before {
		t.Fatalf("fingerprint ring advanced after all detectors were excluded: got %d, want %d", got, before)
	}
}

func TestNativeDPIRetransmissionFilterKeepsGnutellaContinuationActive(t *testing.T) {
	reader := newNativeDPIReader("")
	state := &nativeDPIDetectionFlowState{}
	packet := extraTCPPacket(50000, 443, []byte("GIV 123\n\n"))
	reader.detectTCP(packet, time.Unix(1, 0), state)

	if state.dingTalkExcluded == false || state.paltalkExcluded == false ||
		!state.go406IsExcluded(go406ExcludeEDonkey) || !state.go406IsExcluded(go406ExcludeXDMCP) {
		t.Fatal("non-Gnutella detectors should have excluded the GIV continuation packet")
	}
	if state.go406IsExcluded(go406ExcludeGnutella) {
		t.Fatal("Gnutella must remain active while waiting for the continuation")
	}
	if !reader.hasActiveTCPRetransmissionDetectors(state) {
		t.Fatal("Gnutella continuation should keep the shared retransmission filter active")
	}
}

func TestNativeDPIRetransmissionFilterHonorsProtocolPolicyAndFlowState(t *testing.T) {
	policy, err := parseNetifyProtocolPolicy("ALL=exclude,Gnutella=include")
	if err != nil {
		t.Fatal(err)
	}
	reader := newNativeDPIReader("")
	reader.protocolPolicy = policy
	state := &nativeDPIDetectionFlowState{}
	if !reader.hasActiveTCPRetransmissionDetectors(state) {
		t.Fatal("explicitly enabled Gnutella detector should be active")
	}
	state.go406Exclude(go406ExcludeGnutella)
	if reader.hasActiveTCPRetransmissionDetectors(state) {
		t.Fatal("disabled detectors must not keep the filter active after Gnutella excludes")
	}

	reader.protocolPolicy = defaultNetifyProtocolPolicy()
	state = &nativeDPIDetectionFlowState{application: "HTTP"}
	if reader.hasActiveTCPRetransmissionDetectors(state) {
		t.Fatal("classified flows must not keep the pre-classification retransmission filter active")
	}
	if reader.hasActiveTCPRetransmissionDetectors(nil) {
		t.Fatal("nil flow state must not activate the retransmission filter")
	}
}
