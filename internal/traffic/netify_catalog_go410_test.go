package traffic

import "testing"

// Netify IDs and labels are checked against the currently published protocol
// catalog: https://www.netify.ai/documentation/agent/protocols/catalog.
func TestGo410SoftProtocolDisplayNamesMatchPublishedCatalog(t *testing.T) {
	cases := []struct {
		id   uint16
		want string
	}{
		{15, "X-WINDOWS_DISPLAY"},
		{22, "DIRECT_DOWNLOAD_LINK"},
		{28, "VMWARE"},
		{35, "GNUTELLA"},
		{47, "XBOX"},
		{97, "AFP"},
		{110, "ACTIVESYNC"},
		{114, "MSSQL_TDS"},
		{115, "PPTP"},
		{152, "GPRS_TUNNELING"},
		{174, "REAL_TIME_MESSAGING"},
		{191, "OOKLA_SPEEDTEST"},
		{198, "MPEG_TRANSPORT_STREAM"},
		{226, "GIT"},
		{235, "CSGO"},
		{244, "DTLS"},
		{245, "GOOGLE_MEET_DUO"},
		{432, "NEXON"},
		{433, "BLIZZARD"},
		{434, "LagoFast"},
		{435, "GearUP"},
	}
	for _, tc := range cases {
		if got := netifySoftProtocolDisplayName(tc.id); got != tc.want {
			t.Errorf("protocol ID %d display name = %q, want %q", tc.id, got, tc.want)
		}
	}
}

func TestGo410UnknownOrUnlistedIDsAreNotAssignedLegacyNames(t *testing.T) {
	for _, id := range []uint16{26, 46, 49, 68, 70, 72, 118, 119, 120, 143, 157, 163, 169, 176, 178, 179, 180, 186, 187, 193, 195, 197, 199, 200, 202, 203, 205, 210, 211, 212, 215, 217, 218, 219, 220, 221, 224, 225, 228, 231, 232, 233, 234, 239, 240, 241, 242, 249, 250, 251, 252, 253, 254} {
		if got := netifySoftProtocolDisplayName(id); got != "" {
			t.Errorf("unlisted/unknown protocol ID %d is displayed as %q", id, got)
		}
	}
}

func TestGo410XWindowsDisplayCatalogLabelAndLegacyAlias(t *testing.T) {
	info, ok := netifyProtocolForApp("XDMCP")
	if !ok {
		t.Fatal("XDMCP detector is not registered")
	}
	if info.ID != 15 || info.Name != "X-WINDOWS_DISPLAY" {
		t.Fatalf("XDMCP detector maps to Netify ID/name %d/%q, want 15/X-WINDOWS_DISPLAY", info.ID, info.Name)
	}
	for _, selector := range []string{"XDMCP", "X-WINDOWS_DISPLAY", "X-Windows-Display", "15"} {
		policy, err := parseNetifyProtocolPolicy("ALL=exclude," + selector + "=include")
		if err != nil {
			t.Fatalf("parse selector %q: %v", selector, err)
		}
		if !policy.Allows("XDMCP") {
			t.Errorf("selector %q did not enable the XDMCP/X-Windows Display detector", selector)
		}
	}
}

func TestGo410FallbackDoesNotShadowNativeRegistry(t *testing.T) {
	for id := range netifyCatalogProtocolNames {
		if info, ok := netifyProtocolInfoByID(id); ok {
			t.Errorf("fallback ID %d duplicates native registry entry %q", id, info.Name)
		}
	}
}
