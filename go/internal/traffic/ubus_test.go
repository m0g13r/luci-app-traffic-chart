package traffic

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func encodeBlobMessageAttribute(name string, typ uint8, value []byte) []byte {
	payload := make([]byte, 2, 2+len(name)+1+len(value)+2)
	binary.BigEndian.PutUint16(payload, uint16(len(name)))
	payload = append(payload, name...)
	payload = append(payload, 0)
	for len(payload)%blobMsgAlign != 0 {
		payload = append(payload, 0)
	}
	payload = append(payload, value...)
	length := 4 + len(payload)
	word := blobAttrExt | uint32(typ)<<24 | uint32(length)
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], word)
	encoded := append(header[:], payload...)
	for len(encoded)%blobAttrAlign != 0 {
		encoded = append(encoded, 0)
	}
	return encoded
}

func encodeBlobMessageTable(value map[string]any) []byte {
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var encoded []byte
	for _, key := range keys {
		encoded = append(encoded, encodeBlobMessageValue(key, value[key])...)
	}
	return encoded
}

func encodeUbusLookupReply(object string, objectID uint32) []byte {
	attrs := appendBlobAttribute(nil, ubusAttrObjPath, append([]byte(object), 0))
	return appendBlobAttribute(attrs, ubusAttrObjID, uint32Bytes(objectID))
}

func encodeBlobMessageValue(name string, value any) []byte {
	switch v := value.(type) {
	case string:
		return encodeBlobMessageAttribute(name, blobMsgTypeString, append([]byte(v), 0))
	case map[string]any:
		return encodeBlobMessageAttribute(name, blobMsgTypeTable, encodeBlobMessageTable(v))
	case []any:
		var items []byte
		for _, item := range v {
			items = append(items, encodeBlobMessageValue("", item)...)
		}
		return encodeBlobMessageAttribute(name, blobMsgTypeArray, items)
	case bool:
		value := byte(0)
		if v {
			value = 1
		}
		return encodeBlobMessageAttribute(name, blobMsgTypeInt8, []byte{value})
	case uint32:
		return encodeBlobMessageAttribute(name, blobMsgTypeInt32, uint32Bytes(v))
	case uint64:
		var raw [8]byte
		binary.BigEndian.PutUint64(raw[:], v)
		return encodeBlobMessageAttribute(name, blobMsgTypeInt64, raw[:])
	case uint16:
		var raw [2]byte
		binary.BigEndian.PutUint16(raw[:], v)
		return encodeBlobMessageAttribute(name, blobMsgTypeInt16, raw[:])
	case float64:
		var raw [8]byte
		binary.BigEndian.PutUint64(raw[:], math.Float64bits(v))
		return encodeBlobMessageAttribute(name, blobMsgTypeDouble, raw[:])
	default:
		return nil
	}
}

func TestDecodeBlobMessageTableRoundTrip(t *testing.T) {
	input := map[string]any{
		"hostname": "router",
		"count":    uint32(17),
		"large":    uint64(1 << 40),
		"small":    uint16(513),
		"ratio":    1.25,
		"active":   true,
		"nested": map[string]any{
			"address": "192.0.2.17",
		},
		"addresses": []any{
			map[string]any{"address": "2001:db8::17"},
			map[string]any{"address": "2001:db8::18"},
		},
	}
	got, err := decodeBlobMessageList(encodeBlobMessageTable(input), true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, map[string]any{
		"hostname": "router",
		"count":    uint32(17),
		"large":    uint64(1 << 40),
		"small":    uint16(513),
		"ratio":    1.25,
		"active":   true,
		"nested": map[string]any{
			"address": "192.0.2.17",
		},
		"addresses": []any{
			map[string]any{"address": "2001:db8::17"},
			map[string]any{"address": "2001:db8::18"},
		},
	}) {
		t.Fatalf("decoded table mismatch: %#v", got)
	}
}

func TestDecodeBlobMessageRejectsMalformedAttributes(t *testing.T) {
	cases := [][]byte{
		{},
		{0, 0, 0, 3},
		{0x80, 0, 0, 4},
		{0x83, 0, 0, 5, 0},
	}
	for i, raw := range cases {
		if _, _, err := decodeBlobMessageAttribute(raw); err == nil {
			t.Errorf("malformed case %d unexpectedly decoded", i)
		}
	}
}

// These bytes are laid out according to libubox's blobmsg_hdrlen():
// name "up" is 2 + 2 + 1 = 5 bytes and is padded to 8 bytes (4-byte
// alignment). The one-byte INT8 value follows at byte offset 8 of the
// attribute payload. The previous Go implementation aligned this header
// to only 2 bytes and therefore interpreted three bytes as the bool value.
func TestDecodeBlobMessageUsesOpenWrtFourByteNameAlignment(t *testing.T) {
	wire := []byte{
		0x87, 0x00, 0x00, 0x0d, // extended BLOBMSG_TYPE_INT8, raw length 13
		0x00, 0x02, 'u', 'p', // namelen=2, name="up"
		0x00, 0x00, 0x00, 0x00, // NUL + padding to 4-byte boundary
		0x01,             // bool true (INT8)
		0x00, 0x00, 0x00, // outer blob attribute padding to 4 bytes
	}

	got, consumed, err := decodeBlobMessageAttribute(wire)
	if err != nil {
		t.Fatalf("decode OpenWrt blobmsg INT8: %v", err)
	}
	if consumed != len(wire) {
		t.Fatalf("consumed %d bytes, want %d", consumed, len(wire))
	}
	if got.name != "up" || got.value != true {
		t.Fatalf("decoded attribute = (%q, %#v), want (up, true)", got.name, got.value)
	}
}

func TestEncodeUbusBlobmsgUsesOpenWrtFourByteNameAlignment(t *testing.T) {
	want := []byte{
		0x87, 0x00, 0x00, 0x0d, // extended BLOBMSG_TYPE_INT8, raw length 13
		0x00, 0x02, 'u', 'p', // namelen=2, name="up"
		0x00, 0x00, 0x00, 0x00, // NUL + padding to 4-byte boundary
		0x01,             // bool true (INT8)
		0x00, 0x00, 0x00, // outer blob attribute padding to 4 bytes
	}
	got := appendUbusBlobmsgAttribute(nil, "up", blobMsgTypeInt8, []byte{1})
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("encoded blobmsg = % x, want % x", got, want)
	}
}

func TestUbusRequestRejectsUnexpectedResponsePeer(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	serverErr := make(chan error, 1)
	go func() {
		request, err := readUbusMessage(server)
		if err != nil {
			serverErr <- err
			return
		}
		serverErr <- writeUbusMessage(server, ubusMsgStatus, request.seq, 7, appendBlobAttribute(nil, ubusAttrStatus, uint32Bytes(0)))
	}()
	if _, err := ubusRequest(client, 1, ubusMsgLookup, 0, 0, nil); err == nil {
		t.Fatal("ubus request accepted response for a different peer")
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestEncodeUbusBlobmsgTableRoundTripWithNestedArray(t *testing.T) {
	input := map[string]any{
		"config":  "netifyd",
		"section": "main",
		"values": map[string]any{
			"internal_if": []any{
				`br-lan -F "ip or ip6"`,
				`br-guest -F "udp port 53"`,
			},
		},
	}
	raw, err := encodeUbusBlobmsgTable(input)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeBlobMessageList(raw, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, input) {
		t.Fatalf("blobmsg request round trip = %#v, want %#v", got, input)
	}
}

func TestCallUbusMethodSendsArgumentsThroughBlobmsg(t *testing.T) {
	listener, err := net.Listen("unix", t.TempDir()+"/ubus.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		if err := writeUbusMessage(conn, ubusMsgHello, 0, 42, nil); err != nil {
			serverErr <- err
			return
		}

		lookup, err := readUbusMessage(conn)
		if err != nil {
			serverErr <- err
			return
		}
		lookupAttrs, err := parseBlobAttributeMap(lookup.body)
		if err != nil {
			serverErr <- err
			return
		}
		if lookup.typ != ubusMsgLookup || string(lookupAttrs[ubusAttrObjPath]) != "uci\x00" {
			serverErr <- fmt.Errorf("unexpected lookup request: type=%d attrs=%v", lookup.typ, lookupAttrs)
			return
		}
		if err := writeUbusMessage(conn, ubusMsgData, lookup.seq, 0, encodeUbusLookupReply("uci", 77)); err != nil {
			serverErr <- err
			return
		}
		if err := writeUbusMessage(conn, ubusMsgStatus, lookup.seq, 0, appendBlobAttribute(nil, ubusAttrStatus, uint32Bytes(0))); err != nil {
			serverErr <- err
			return
		}

		invoke, err := readUbusMessage(conn)
		if err != nil {
			serverErr <- err
			return
		}
		invokeAttrs, err := parseBlobAttributeMap(invoke.body)
		if err != nil {
			serverErr <- err
			return
		}
		args, err := decodeBlobMessageList(invokeAttrs[ubusAttrData], true)
		if err != nil {
			serverErr <- err
			return
		}
		want := map[string]any{
			"config":  "netifyd",
			"section": "main",
			"values": map[string]any{
				"internal_if": []any{`br-lan -F "ip or ip6"`},
			},
		}
		if invoke.typ != ubusMsgInvoke || invoke.peer != 77 || string(invokeAttrs[ubusAttrMethod]) != "set\x00" || !reflect.DeepEqual(args, want) {
			serverErr <- fmt.Errorf("unexpected invoke: type=%d peer=%d method=%q args=%#v", invoke.typ, invoke.peer, invokeAttrs[ubusAttrMethod], args)
			return
		}
		if err := writeUbusMessage(conn, ubusMsgData, invoke.seq, 77, appendBlobAttribute(nil, ubusAttrData, nil)); err != nil {
			serverErr <- err
			return
		}
		if err := writeUbusMessage(conn, ubusMsgStatus, invoke.seq, 77, appendBlobAttribute(nil, ubusAttrStatus, uint32Bytes(0))); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	args := map[string]any{
		"config":  "netifyd",
		"section": "main",
		"values": map[string]any{
			"internal_if": []any{`br-lan -F "ip or ip6"`},
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := callUbusMethod(ctx, listener.Addr().String(), "uci", "set", args); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestCallUbusJSONSelectsExactObjectFromPrefixLookup(t *testing.T) {
	listener, err := net.Listen("unix", t.TempDir()+"/ubus.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer conn.Close()
		if err := writeUbusMessage(conn, ubusMsgHello, 0, 42, nil); err != nil {
			serverErr <- err
			return
		}
		lookup, err := readUbusMessage(conn)
		if err != nil {
			serverErr <- err
			return
		}
		lookupAttrs, err := parseBlobAttributeMap(lookup.body)
		if err != nil {
			serverErr <- err
			return
		}
		if got := strings.TrimRight(string(lookupAttrs[ubusAttrObjPath]), "\x00"); got != "network.interface" {
			serverErr <- fmt.Errorf("lookup object = %q", got)
			return
		}

		// ubusd's prefix lookup returns the parent and all matching children.
		// The exact parent entry is intentionally first; the old merged-map
		// implementation overwrote its ID with the last child (wan).
		for _, reply := range []struct {
			path string
			id   uint32
		}{
			{path: "network.interface", id: 77},
			{path: "network.interface.modem", id: 88},
			{path: "network.interface.wan", id: 99},
		} {
			if err := writeUbusMessage(conn, ubusMsgData, lookup.seq, 0, encodeUbusLookupReply(reply.path, reply.id)); err != nil {
				serverErr <- err
				return
			}
		}
		if err := writeUbusMessage(conn, ubusMsgStatus, lookup.seq, 0, appendBlobAttribute(nil, ubusAttrStatus, uint32Bytes(0))); err != nil {
			serverErr <- err
			return
		}

		invoke, err := readUbusMessage(conn)
		if err != nil {
			serverErr <- err
			return
		}
		invokeAttrs, err := parseBlobAttributeMap(invoke.body)
		if err != nil {
			serverErr <- err
			return
		}
		if invoke.typ != ubusMsgInvoke || invoke.peer != 77 || strings.TrimRight(string(invokeAttrs[ubusAttrMethod]), "\x00") != "dump" {
			serverErr <- fmt.Errorf("invoke used wrong object: type=%d peer=%d attrs=%v", invoke.typ, invoke.peer, invokeAttrs)
			return
		}
		dump := map[string]any{"interface": []any{
			map[string]any{
				"interface": "modem", "device": "eth0.7", "l3_device": "eth0.7",
				"up": true, "pending": false, "available": true, "autostart": true, "dynamic": false,
				"uptime": uint32(120), "metric": uint32(0), "route": []any{},
				"ipv4-address": []any{map[string]any{"address": "192.168.16.2", "mask": uint32(24)}},
				"ipv6-address": []any{},
			},
			map[string]any{
				"interface": "wan", "device": "eth0.7", "l3_device": "pppoe-wan",
				"up": true, "pending": false, "available": true, "autostart": true, "dynamic": false,
				"uptime": uint32(120), "metric": uint32(1),
				"route":        []any{map[string]any{"target": "0.0.0.0", "mask": uint32(0), "nexthop": "62.52.193.30", "source": "0.0.0.0/0"}},
				"ipv4-address": []any{map[string]any{"address": "77.181.77.220", "mask": uint32(32)}},
				"ipv6-address": []any{},
			},
		}}
		data := appendBlobAttribute(nil, ubusAttrData, encodeBlobMessageTable(dump))
		if err := writeUbusMessage(conn, ubusMsgData, invoke.seq, 77, data); err != nil {
			serverErr <- err
			return
		}
		if err := writeUbusMessage(conn, ubusMsgStatus, invoke.seq, 77, appendBlobAttribute(nil, ubusAttrStatus, uint32Bytes(0))); err != nil {
			serverErr <- err
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	raw, err := callUbusJSON(ctx, listener.Addr().String(), "network.interface", "dump")
	if err != nil {
		t.Fatal(err)
	}
	var dump nssNetworkDump
	if err := json.Unmarshal(raw, &dump); err != nil {
		t.Fatal(err)
	}
	gotLogicals, resolveErr := resolveNSSLogicalInterfaces(raw, "eth0", "eth0.7", nil,
		[]byte("default via fe80::1 dev pppoe-wan metric 1\n"))
	if resolveErr != nil {
		t.Fatal(resolveErr)
	}
	if !reflect.DeepEqual(gotLogicals, []string{"wan"}) {
		t.Fatalf("logical interfaces = %#v, want [wan] because PPPoE owns the active default route; dump=%s", gotLogicals, raw)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	interfaces := decoded["interface"].([]any)
	modem := interfaces[0].(map[string]any)
	if modem["up"] != true || modem["pending"] != false || modem["available"] != true {
		t.Fatalf("OpenWrt boolean fields decoded incorrectly: %#v", modem)
	}
	addresses := modem["ipv4-address"].([]any)
	if addresses[0].(map[string]any)["address"] != "192.168.16.2" {
		t.Fatalf("OpenWrt nested address array decoded incorrectly: %#v", modem)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}
