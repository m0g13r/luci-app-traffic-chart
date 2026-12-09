package traffic

import (
	"encoding/binary"
	"hash/crc32"
	"net/netip"
	"testing"
	"time"
)

// bitwiseCRC32c is an independent reference (reflected polynomial 0x82F63B78).
func bitwiseCRC32c(data []byte) uint32 {
	crc := ^uint32(0)
	for _, b := range data {
		crc ^= uint32(b)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = crc>>1 ^ 0x82F63B78
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

// sctpWire builds a complete SCTP packet with a correct CRC32c checksum.
func sctpWire(vtag uint32, chunks []byte) []byte {
	raw := make([]byte, 12+len(chunks))
	binary.BigEndian.PutUint16(raw[0:2], 3868)
	binary.BigEndian.PutUint16(raw[2:4], 3868)
	binary.BigEndian.PutUint32(raw[4:8], vtag)
	copy(raw[12:], chunks)
	binary.LittleEndian.PutUint32(raw[8:12], bitwiseCRC32c(raw))
	return raw
}

func parseSCTPWire(t *testing.T, raw []byte) networkPacket {
	t.Helper()
	p, ok := parseTransportPayload(netip.MustParseAddr("192.0.2.45"), netip.MustParseAddr("198.51.100.45"), ipProtoSCTP, raw)
	if !ok {
		t.Fatal("SCTP packet rejected by transport parser")
	}
	return p
}

func TestSCTPCRC32cMatchesRFC3720Vector(t *testing.T) {
	// RFC 3720 appendix B.4: 32 zero bytes have CRC32c 0x8A9136AA.
	if got := bitwiseCRC32c(make([]byte, 32)); got != 0x8A9136AA {
		t.Fatalf("reference CRC32c=%#x", got)
	}
	if got := crc32cForTest(make([]byte, 32)); got != 0x8A9136AA {
		t.Fatalf("table CRC32c=%#x", got)
	}
}

func crc32cForTest(b []byte) uint32 {
	return crc32.Checksum(b, sctpCRC32cTable)
}

func TestSCTPChecksumValidationTristate(t *testing.T) {
	chunk := go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, 1, 0, 0, sctpPPIDDiameter, go364DiameterMessage())
	good := sctpWire(0x01020304, chunk)
	if parseSCTPWire(t, good).sctpChecksumInvalid {
		t.Fatal("correct CRC32c flagged invalid")
	}
	bad := append([]byte(nil), good...)
	bad[len(bad)-3] ^= 0x01
	if !parseSCTPWire(t, bad).sctpChecksumInvalid {
		t.Fatal("corrupted payload not flagged invalid")
	}
	swapped := append([]byte(nil), good...)
	copy(swapped[8:12], []byte{good[11], good[10], good[9], good[8]})
	if !parseSCTPWire(t, swapped).sctpChecksumInvalid {
		t.Fatal("byte-swapped checksum accepted")
	}
	offload := append([]byte(nil), good...)
	copy(offload[8:12], []byte{0, 0, 0, 0})
	if parseSCTPWire(t, offload).sctpChecksumInvalid {
		t.Fatal("zero (offloaded) checksum must stay unknown, not invalid")
	}
}

func TestSCTPInvalidChecksumDoesNotClassifyOrContinueMessages(t *testing.T) {
	message := go364DiameterMessage()
	now := time.Unix(1_801_200_000, 0)

	t.Run("single message", func(t *testing.T) {
		r := newNativeDPIReader("")
		raw := sctpWire(7, go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, 10, 0, 0, sctpPPIDDiameter, message))
		raw[8] ^= 0xff
		p := parseSCTPWire(t, raw)
		r.processPacket(p, now)
		if go365DiameterRecorded(r, p) {
			t.Fatal("corrupt SCTP packet classified as Diameter")
		}
	})

	t.Run("valid message with offloaded checksum", func(t *testing.T) {
		r := newNativeDPIReader("")
		raw := sctpWire(7, go365SCTPDataChunk(sctpDataFlagBegin|sctpDataFlagEnd, 10, 0, 0, sctpPPIDDiameter, message))
		copy(raw[8:12], []byte{0, 0, 0, 0})
		p := parseSCTPWire(t, raw)
		r.processPacket(p, now)
		if !go365DiameterRecorded(r, p) {
			t.Fatal("offloaded-checksum Diameter message was not classified")
		}
	})

	t.Run("corrupt middle fragment discards partial message", func(t *testing.T) {
		r := newNativeDPIReader("")
		first := parseSCTPWire(t, sctpWire(9, go365SCTPDataChunk(sctpDataFlagBegin, 20, 0, 0, sctpPPIDDiameter, message[:10])))
		rawLast := sctpWire(9, go365SCTPDataChunk(sctpDataFlagEnd, 21, 0, 0, sctpPPIDDiameter, message[10:]))
		rawLast[len(rawLast)-1] ^= 0x80
		last := parseSCTPWire(t, rawLast)
		r.processPacket(first, now)
		r.processPacket(last, now.Add(time.Millisecond))
		if go365DiameterRecorded(r, last) {
			t.Fatal("fragment with invalid CRC32c completed a message")
		}
		if len(r.sctpMessages) != 0 {
			t.Fatalf("invalid checksum retained partial state: %d", len(r.sctpMessages))
		}
	})
}
