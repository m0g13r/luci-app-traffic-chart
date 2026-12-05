package traffic

import (
	"testing"
	"time"
)

func TestNativeDPIIdentifiesGo362TruphoneSubprotocol(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload string
		want    string
	}{
		{
			name: "single-quoted Truphone domain",
			payload: "<?xml version='1.0'?><stream:stream xmlns:stream='http://etherx.jabber.org/streams' " +
				"from='im.truphone.com'>",
			want: "TruPhone",
		},
		{
			name: "double-quoted Truphone domain",
			payload: `<stream:stream xmlns:stream="http://etherx.jabber.org/streams" ` +
				`from="im.truphone.com">`,
			want: "TruPhone",
		},
		{
			name: "ordinary XMPP stream",
			payload: "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' " +
				"from='example.test'>",
			want: "XMPP",
		},
		{
			name: "Truphone marker without stream prefix",
			payload: "<presence xmlns='http://jabber.org/protocol/client' " +
				"from='im.truphone.com'>",
			want: "XMPP",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := []byte(tc.payload)
			if got := nativeXMPPTCPApplication(payload, nil); got != tc.want {
				t.Fatalf("XMPP application=%q, want %q", got, tc.want)
			}
		})
	}

	reader := newNativeDPIReader("")
	packet := extraTCPPacket(50000, 5222, []byte("<stream:stream xmlns:stream='http://etherx.jabber.org/streams' from='im.truphone.com'>"))
	policy, err := parseNetifyProtocolPolicy("ALL=exclude,TRUPHONE=include")
	if err != nil {
		t.Fatal(err)
	}
	reader.protocolPolicy = policy
	if !reader.processPacket(packet, time.Unix(1_801_700_000, 0)) {
		t.Fatal("explicitly enabled Truphone detector was not accepted")
	}
	key := tupleKey("tcp", packet.src.String(), packet.dst.String(), int(packet.srcPort), int(packet.dstPort))
	entry, ok := reader.entries[key]
	if !ok || entry.App != "TruPhone" || entry.ProtocolID != 101 || entry.MasterID != 101 {
		t.Fatalf("Truphone dpi.map entry=%#v present=%v", entry, ok)
	}
}

func TestNetifyGo362TruphoneIDsAndPolicy(t *testing.T) {
	info, ok := netifyProtocolForApp("TruPhone")
	if !ok || uint16(info.ID) != 101 || uint16(info.MasterID) != 101 ||
		uint16(info.DetectorID) != 101 || info.Name != "TRUPHONE" {
		t.Fatalf("Truphone mapping=%#v known=%v", info, ok)
	}
	if detector, exists := netifyDetectorByProtocolID[netifyProtoTruphone]; !exists || detector != ndpiProtoTruphone {
		t.Fatalf("Truphone reverse mapping=%d,%v", detector, exists)
	}
	policy, err := parseNetifyProtocolPolicy("TRUPHONE=exclude")
	if err != nil || policy.Allows("TruPhone") {
		t.Fatalf("Truphone exclude policy=%#v err=%v", policy, err)
	}
}
