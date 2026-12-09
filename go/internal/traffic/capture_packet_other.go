//go:build !linux

package traffic

import (
	"fmt"
	"time"
)

type capturedNetworkPacket struct {
	iface     string
	srcMAC    [6]byte
	hasSrcMAC bool
	data      []byte
	at        time.Time
	vlanID    uint16
	vlanKnown bool
}

type nativePacketCapture struct{}

func openNativePacketCapture([]string, ...bool) (*nativePacketCapture, error) {
	return nil, fmt.Errorf("native packet capture requires Linux AF_PACKET")
}
func (*nativePacketCapture) Close()                                {}
func (*nativePacketCapture) Packets() <-chan capturedNetworkPacket { return nil }
func (*nativePacketCapture) Errors() <-chan error                  { return nil }

// releaseNativePacketBuffer is a no-op on platforms without Linux AF_PACKET capture.
func releaseNativePacketBuffer([]byte) {}
