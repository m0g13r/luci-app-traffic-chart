package traffic

import (
	"reflect"
	"testing"
)

func TestCaptureAddressesFromSnapshotFiltersDevicesAndDeduplicates(t *testing.T) {
	snapshot := []byte("" +
		"2: br-lan inet 192.168.1.1/24 scope global br-lan\n" +
		"2: br-lan inet6 2001:db8::1/64 scope global br-lan\n" +
		"2: br-lan inet6 fe80::1/64 scope link br-lan\n" +
		"3: eth0@wan inet 192.0.2.2/24 scope global eth0\n" +
		"4: lo inet 127.0.0.1/8 scope host lo\n" +
		"5: br-lan inet 192.168.1.1/24 scope global br-lan\n")
	got := captureAddressesFromSnapshot(snapshot, map[string]struct{}{"br-lan": {}})
	want := []string{"192.168.1.1", "2001:db8::1", "fe80::1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("captureAddressesFromSnapshot() = %#v; want %#v", got, want)
	}
}
