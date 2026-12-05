//go:build linux

package traffic

import (
	"encoding/binary"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func benchmarkPacketSocketControl() []byte {
	stamp := syscall.Timespec{Sec: 1_800_000_000, Nsec: 123_456_789}
	timestampSize := int(unsafe.Sizeof(stamp))
	auxdataSize := packetAuxdataStructLength
	control := make([]byte, syscall.CmsgSpace(timestampSize)+syscall.CmsgSpace(auxdataSize))

	timestampHeader := (*syscall.Cmsghdr)(unsafe.Pointer(&control[0]))
	timestampHeader.SetLen(syscall.CmsgLen(timestampSize))
	timestampHeader.Level = syscall.SOL_SOCKET
	timestampHeader.Type = soTimestampNS
	timestampData := syscall.CmsgLen(0)
	copy(control[timestampData:timestampData+timestampSize], unsafe.Slice((*byte)(unsafe.Pointer(&stamp)), timestampSize))

	auxOffset := syscall.CmsgSpace(timestampSize)
	auxHeader := (*syscall.Cmsghdr)(unsafe.Pointer(&control[auxOffset]))
	auxHeader.SetLen(syscall.CmsgLen(auxdataSize))
	auxHeader.Level = solPacket
	auxHeader.Type = packetAuxdata
	auxData := auxOffset + syscall.CmsgLen(0)
	binary.NativeEndian.PutUint32(control[auxData:auxData+4], tpStatusVLANValid)
	binary.NativeEndian.PutUint16(control[auxData+16:auxData+18], 37)
	return control
}

var (
	packetMetadataTimeSink time.Time
	packetMetadataBoolSink bool
	packetMetadataVLANSink uint16
)

func BenchmarkPacketSocketMetadata(b *testing.B) {
	control := benchmarkPacketSocketControl()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		packetMetadataTimeSink, packetMetadataBoolSink, packetMetadataVLANSink, packetMetadataBoolSink = packetSocketMetadata(control, true)
	}
}

func BenchmarkParseSocketControlMessagesBaseline(b *testing.B) {
	control := benchmarkPacketSocketControl()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		messages, err := syscall.ParseSocketControlMessage(control)
		if err != nil {
			b.Fatal(err)
		}
		packetMetadataBoolSink = len(messages) == 2 && messages[0].Header.Type == soTimestampNS && messages[1].Header.Type == packetAuxdata
	}
}

func TestPacketSocketMetadataReadsTimestampAndVLANInPlace(t *testing.T) {
	control := benchmarkPacketSocketControl()
	gotTime, timestampPresent, vlanID, vlanPresent := packetSocketMetadata(control, true)
	wantTime := time.Unix(1_800_000_000, 123_456_789)
	if !timestampPresent || !gotTime.Equal(wantTime) {
		t.Fatalf("timestamp=%v present=%v; want %v", gotTime, timestampPresent, wantTime)
	}
	if !vlanPresent || vlanID != 37 {
		t.Fatalf("VLAN=%d present=%v; want 37, true", vlanID, vlanPresent)
	}
	gotTime, timestampPresent, vlanID, vlanPresent = packetSocketMetadata(control, false)
	if timestampPresent || !gotTime.IsZero() {
		t.Fatalf("disabled timestamp parsed as %v, %v", gotTime, timestampPresent)
	}
	if !vlanPresent || vlanID != 37 {
		t.Fatalf("VLAN-only parse=%d present=%v; want 37, true", vlanID, vlanPresent)
	}
}

func TestPacketSocketMetadataMalformedControlFailsClosed(t *testing.T) {
	control := make([]byte, syscall.CmsgSpace(4))
	header := (*syscall.Cmsghdr)(unsafe.Pointer(&control[0]))
	header.SetLen(1)
	header.Level = syscall.SOL_SOCKET
	header.Type = soTimestampNS
	gotTime, timestampPresent, vlanID, vlanPresent := packetSocketMetadata(control, true)
	if !gotTime.IsZero() || timestampPresent || vlanID != 0 || vlanPresent {
		t.Fatalf("malformed control data was partially accepted: %v %v %d %v", gotTime, timestampPresent, vlanID, vlanPresent)
	}
}
