package traffic

import (
	"strconv"
	"testing"
)

func TestGo408BlizzardNetifyCatalogIDsAndLegacyIDRejection(t *testing.T) {
	cases := []struct {
		app string
		id  netifyProtocolID
	}{
		{"WorldOfWarcraft", 76},
		{"Blizzard", 433},
	}
	for _, tc := range cases {
		info, ok := netifyProtocolForApp(tc.app)
		if !ok {
			t.Fatalf("%s is not registered", tc.app)
		}
		if info.ID != tc.id || info.MasterID != tc.id || info.DetectorID != ndpiProtoBlizzard {
			t.Errorf("%s mapping = ID/master/detector %d/%d/%d, want %d/%d/%d",
				tc.app, info.ID, info.MasterID, info.DetectorID, tc.id, tc.id, ndpiProtoBlizzard)
		}
		selector := strconv.Itoa(int(tc.id))
		policy, err := parseNetifyProtocolPolicy("ALL=exclude," + selector + "=include")
		if err != nil {
			t.Fatalf("parse current ID selector %s: %v", selector, err)
		}
		if !policy.Allows(tc.app) {
			t.Errorf("current numeric selector %s did not enable %s", selector, tc.app)
		}
	}

	// 47 is Xbox in the current Netify catalog and 221 is not the current
	// Blizzard ID. Neither may accidentally enable the shared Blizzard DPI bit.
	for _, legacy := range []string{"47", "221"} {
		policy, err := parseNetifyProtocolPolicy("ALL=exclude," + legacy + "=include")
		if err != nil {
			t.Fatalf("parse legacy numeric selector %s: %v", legacy, err)
		}
		for _, app := range []string{"WorldOfWarcraft", "Blizzard"} {
			if policy.Allows(app) {
				t.Errorf("legacy selector %s unexpectedly enabled %s", legacy, app)
			}
		}
	}
}

func TestGo408BlizzardCatalogFallbackDisplayNames(t *testing.T) {
	cases := []struct {
		id   uint16
		want string
	}{
		{47, "XBOX"},
		{76, "WORLDOFWARCRAFT"},
		{433, "BLIZZARD"},
	}
	for _, tc := range cases {
		if got := netifySoftProtocolDisplayName(tc.id); got != tc.want {
			t.Errorf("protocol %d display name = %q, want %q", tc.id, got, tc.want)
		}
	}
	if got := netifySoftProtocolDisplayName(221); got == "BLIZZARD" {
		t.Fatalf("retired/unknown ID 221 is still displayed as Blizzard")
	}
}
