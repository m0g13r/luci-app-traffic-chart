package traffic

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"reflect"
	"sort"
	"testing"
	"time"
)

func encodeBlobMessageAttribute(name string, typ uint8, value []byte) []byte {
	payload := make([]byte, 2, 2+len(name)+1+len(value)+2)
	binary.BigEndian.PutUint16(payload, uint16(len(name)))
	payload = append(payload, name...)
	payload = append(payload, 0)
	if len(payload)%2 != 0 {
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
		if err := writeUbusMessage(conn, ubusMsgData, lookup.seq, 0, appendBlobAttribute(nil, ubusAttrObjID, uint32Bytes(77))); err != nil {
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
