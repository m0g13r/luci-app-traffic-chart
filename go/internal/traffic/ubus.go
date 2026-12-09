package traffic

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	ubusSocketDefault = "/var/run/ubus/ubus.sock"
	ubusHeaderSize    = 8
	ubusMaxMessage    = 1 << 20

	ubusMsgHello  = 0
	ubusMsgStatus = 1
	ubusMsgData   = 2
	ubusMsgLookup = 4
	ubusMsgInvoke = 5

	ubusAttrStatus  = 1
	ubusAttrObjPath = 2
	ubusAttrObjID   = 3
	ubusAttrMethod  = 4
	ubusAttrData    = 7

	blobAttrIDMask  = 0x7f000000
	blobAttrExt     = 0x80000000
	blobAttrLenMask = 0x00ffffff
	blobAttrAlign   = 4
	// libubox defines BLOBMSG_ALIGN as 2, which means a 1<<2 (4-byte)
	// boundary, not a 2-byte boundary. blobmsg_hdrlen() uses this for
	// the name header before every blobmsg value.
	blobMsgAlign      = 1 << 2
	blobMsgTypeArray  = 1
	blobMsgTypeTable  = 2
	blobMsgTypeString = 3
	blobMsgTypeInt64  = 4
	blobMsgTypeInt32  = 5
	blobMsgTypeInt16  = 6
	blobMsgTypeInt8   = 7
	blobMsgTypeDouble = 8
)

type ubusMessage struct {
	version byte
	typ     byte
	seq     uint16
	peer    uint32
	body    []byte
}

// callUbusJSON invokes a zero-argument ubus method and converts its blobmsg
// table response to JSON. It speaks directly to ubusd over its Unix socket.
func callUbusJSON(ctx context.Context, socketPath, object, method string) ([]byte, error) {
	result, err := callUbusTable(ctx, socketPath, object, method, nil)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("encode ubus %s.%s response: %w", object, method, err)
	}
	return encoded, nil
}

// callUbusMethod invokes an ubus method with a blobmsg table payload and
// returns its decoded table response. Values support strings, booleans,
// integer scalars, nested maps, and arrays of those values.
func callUbusMethod(ctx context.Context, socketPath, object, method string, args map[string]any) (map[string]any, error) {
	payload, err := encodeUbusBlobmsgTable(args)
	if err != nil {
		return nil, fmt.Errorf("encode ubus %s.%s arguments: %w", object, method, err)
	}
	return callUbusTable(ctx, socketPath, object, method, payload)
}

func callUbusTable(ctx context.Context, socketPath, object, method string, payload []byte) (map[string]any, error) {
	if strings.TrimSpace(socketPath) == "" || strings.TrimSpace(object) == "" || strings.TrimSpace(method) == "" {
		return nil, errors.New("ubus socket, object and method are required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("connect ubus socket: %w", err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	hello, err := readUbusMessage(conn)
	if err != nil {
		return nil, fmt.Errorf("read ubus hello: %w", err)
	}
	if hello.version != 0 || hello.typ != ubusMsgHello || hello.peer <= 1 {
		return nil, fmt.Errorf("invalid ubus hello (version=%d type=%d peer=%d)", hello.version, hello.typ, hello.peer)
	}

	lookupAttrs := appendBlobAttribute(nil, ubusAttrObjPath, append([]byte(object), 0))
	// ubus object lookup is prefix-based, not exact. Looking up
	// "network.interface" can therefore return DATA messages for
	// network.interface, network.interface.modem, network.interface.wan,
	// and other child objects. Keep the individual DATA messages and select
	// the exact object path; merging them would overwrite OBJID with whichever
	// child object happened to be returned last.
	lookupReplies, err := ubusRequestMessages(conn, 1, ubusMsgLookup, 0, 0, lookupAttrs)
	if err != nil {
		return nil, fmt.Errorf("look up ubus object %q: %w", object, err)
	}
	objectID, ok := findUbusExactObjectID(lookupReplies, object)
	if !ok || objectID == 0 {
		return nil, fmt.Errorf("ubus object %q lookup returned no exact object path", object)
	}

	invokeAttrs := appendBlobAttribute(nil, ubusAttrObjID, uint32Bytes(objectID))
	invokeAttrs = appendBlobAttribute(invokeAttrs, ubusAttrMethod, append([]byte(method), 0))
	invokeAttrs = appendBlobAttribute(invokeAttrs, ubusAttrData, payload)
	// ubusd rewrites the response peer to the invoked object ID.
	dataReply, err := ubusRequest(conn, 2, ubusMsgInvoke, objectID, objectID, invokeAttrs)
	if err != nil {
		return nil, fmt.Errorf("invoke ubus %s.%s: %w", object, method, err)
	}
	replyPayload, ok := ubusAttributeBytes(dataReply, ubusAttrData)
	if !ok {
		return map[string]any{}, nil
	}
	decoded, err := decodeBlobMessageList(replyPayload, true)
	if err != nil {
		return nil, fmt.Errorf("decode ubus %s.%s response: %w", object, method, err)
	}
	result, ok := decoded.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("ubus %s.%s response is not a table", object, method)
	}
	return result, nil
}

func encodeUbusBlobmsgTable(values map[string]any) ([]byte, error) {
	if len(values) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		if key == "" || strings.ContainsRune(key, '\x00') {
			return nil, fmt.Errorf("invalid blobmsg field name %q", key)
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []byte
	for _, key := range keys {
		encoded, err := encodeUbusBlobmsgValue(key, values[key])
		if err != nil {
			return nil, fmt.Errorf("field %q: %w", key, err)
		}
		out = append(out, encoded...)
	}
	return out, nil
}

func encodeUbusBlobmsgValue(name string, value any) ([]byte, error) {
	var typ uint8
	var payload []byte
	switch v := value.(type) {
	case string:
		if strings.ContainsRune(v, '\x00') {
			return nil, errors.New("string contains NUL")
		}
		typ = blobMsgTypeString
		payload = append([]byte(v), 0)
	case bool:
		typ = blobMsgTypeInt8
		if v {
			payload = []byte{1}
		} else {
			payload = []byte{0}
		}
	case uint8:
		typ, payload = blobMsgTypeInt8, []byte{v}
	case uint16:
		typ = blobMsgTypeInt16
		payload = make([]byte, 2)
		binary.BigEndian.PutUint16(payload, v)
	case uint32:
		typ, payload = blobMsgTypeInt32, uint32Bytes(v)
	case uint64:
		typ = blobMsgTypeInt64
		payload = make([]byte, 8)
		binary.BigEndian.PutUint64(payload, v)
	case map[string]any:
		var err error
		payload, err = encodeUbusBlobmsgTable(v)
		if err != nil {
			return nil, err
		}
		typ = blobMsgTypeTable
	case []string:
		items := make([]any, len(v))
		for i := range v {
			items[i] = v[i]
		}
		return encodeUbusBlobmsgValue(name, items)
	case []any:
		for _, item := range v {
			encoded, err := encodeUbusBlobmsgValue("", item)
			if err != nil {
				return nil, err
			}
			payload = append(payload, encoded...)
		}
		typ = blobMsgTypeArray
	default:
		return nil, fmt.Errorf("unsupported blobmsg value type %T", value)
	}
	return appendUbusBlobmsgAttribute(nil, name, typ, payload), nil
}

func appendUbusBlobmsgAttribute(dst []byte, name string, typ uint8, payload []byte) []byte {
	nameHeader := make([]byte, 2, 2+len(name)+1+1)
	binary.BigEndian.PutUint16(nameHeader, uint16(len(name)))
	nameHeader = append(nameHeader, name...)
	nameHeader = append(nameHeader, 0)
	for len(nameHeader)%blobMsgAlign != 0 {
		nameHeader = append(nameHeader, 0)
	}
	value := append(nameHeader, payload...)
	length := 4 + len(value)
	word := blobAttrExt | uint32(typ)<<24 | uint32(length)
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], word)
	dst = append(dst, header[:]...)
	dst = append(dst, value...)
	for len(dst)%blobAttrAlign != 0 {
		dst = append(dst, 0)
	}
	return dst
}

func ubusRequest(conn net.Conn, seq uint16, typ byte, peer, responsePeer uint32, attrs []byte) (map[uint8][]byte, error) {
	messages, err := ubusRequestMessages(conn, seq, typ, peer, responsePeer, attrs)
	if err != nil {
		return nil, err
	}
	merged := make(map[uint8][]byte)
	for _, message := range messages {
		for id, value := range message {
			merged[id] = value
		}
	}
	return merged, nil
}

// ubusRequestMessages returns every DATA message separately. This matters for
// UBUS_MSG_LOOKUP: ubusd performs prefix matching and may return several
// registered objects, each with its own OBJPATH and OBJID attributes.
func ubusRequestMessages(conn net.Conn, seq uint16, typ byte, peer, responsePeer uint32, attrs []byte) ([]map[uint8][]byte, error) {
	if err := writeUbusMessage(conn, typ, seq, peer, attrs); err != nil {
		return nil, fmt.Errorf("write request: %w", err)
	}
	var data []map[uint8][]byte
	for {
		message, err := readUbusMessage(conn)
		if err != nil {
			return nil, fmt.Errorf("read response: %w", err)
		}
		if message.version != 0 {
			return nil, fmt.Errorf("unsupported ubus protocol version %d", message.version)
		}
		if message.seq != seq {
			continue
		}
		if message.peer != responsePeer {
			return nil, fmt.Errorf("ubus response peer %d does not match request target %d", message.peer, responsePeer)
		}
		responseAttrs, err := parseBlobAttributeMap(message.body)
		if err != nil {
			return nil, fmt.Errorf("parse response attributes: %w", err)
		}
		switch message.typ {
		case ubusMsgData:
			data = append(data, responseAttrs)
		case ubusMsgStatus:
			status, ok := ubusAttributeUint32(responseAttrs, ubusAttrStatus)
			if !ok {
				return nil, errors.New("ubus status response has no status code")
			}
			if status != 0 {
				return nil, fmt.Errorf("ubus request failed with status %d", status)
			}
			return data, nil
		default:
			return nil, fmt.Errorf("unexpected ubus response type %d", message.typ)
		}
	}
}

func findUbusExactObjectID(replies []map[uint8][]byte, object string) (uint32, bool) {
	var found uint32
	for _, reply := range replies {
		path, ok := ubusAttributeBytes(reply, ubusAttrObjPath)
		if !ok || strings.TrimRight(string(path), "\x00") != object {
			continue
		}
		id, ok := ubusAttributeUint32(reply, ubusAttrObjID)
		if !ok || id == 0 {
			continue
		}
		if found != 0 && found != id {
			// An object path must resolve to one object ID in a single lookup.
			return 0, false
		}
		found = id
	}
	return found, found != 0
}

func writeUbusMessage(conn net.Conn, typ byte, seq uint16, peer uint32, attrs []byte) error {
	body := appendBlobAttribute(nil, 0, attrs)
	frame := make([]byte, ubusHeaderSize, ubusHeaderSize+len(body))
	frame[0] = 0
	frame[1] = typ
	binary.BigEndian.PutUint16(frame[2:4], seq)
	binary.BigEndian.PutUint32(frame[4:8], peer)
	frame = append(frame, body...)
	for len(frame) > 0 {
		n, err := conn.Write(frame)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}

func readUbusMessage(conn net.Conn) (ubusMessage, error) {
	var message ubusMessage
	var header [ubusHeaderSize]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return message, err
	}
	message.version = header[0]
	message.typ = header[1]
	message.seq = binary.BigEndian.Uint16(header[2:4])
	message.peer = binary.BigEndian.Uint32(header[4:8])
	var attrHeader [4]byte
	if _, err := io.ReadFull(conn, attrHeader[:]); err != nil {
		return message, err
	}
	word := binary.BigEndian.Uint32(attrHeader[:])
	length := int(word & blobAttrLenMask)
	if word&(blobAttrExt|blobAttrIDMask) != 0 {
		return message, errors.New("ubus message has an invalid root blob attribute")
	}
	if length < 4 || length > ubusMaxMessage {
		return message, fmt.Errorf("invalid blob length %d", length)
	}
	message.body = make([]byte, length)
	copy(message.body[:4], attrHeader[:])
	if _, err := io.ReadFull(conn, message.body[4:]); err != nil {
		return message, err
	}
	return message, nil
}

func appendBlobAttribute(dst []byte, id uint8, payload []byte) []byte {
	length := 4 + len(payload)
	word := uint32(id)<<24 | uint32(length)
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], word)
	dst = append(dst, header[:]...)
	dst = append(dst, payload...)
	for len(dst)%blobAttrAlign != 0 {
		dst = append(dst, 0)
	}
	return dst
}

func uint32Bytes(value uint32) []byte {
	var data [4]byte
	binary.BigEndian.PutUint32(data[:], value)
	return data[:]
}

func parseBlobAttributeMap(root []byte) (map[uint8][]byte, error) {
	if len(root) < 4 {
		return nil, errors.New("short blob root")
	}
	word := binary.BigEndian.Uint32(root[:4])
	length := int(word & blobAttrLenMask)
	if length < 4 || length > len(root) || (word&blobAttrIDMask)>>24 != 0 {
		return nil, errors.New("invalid blob root")
	}
	attributes := make(map[uint8][]byte)
	for offset := 4; offset < length; {
		if length-offset < 4 {
			return nil, errors.New("truncated blob attribute header")
		}
		attributeWord := binary.BigEndian.Uint32(root[offset : offset+4])
		attributeLength := int(attributeWord & blobAttrLenMask)
		if attributeLength < 4 || attributeLength > length-offset {
			return nil, errors.New("invalid blob attribute length")
		}
		id := uint8((attributeWord & blobAttrIDMask) >> 24)
		attributes[id] = append([]byte(nil), root[offset+4:offset+attributeLength]...)
		padded := (attributeLength + blobAttrAlign - 1) &^ (blobAttrAlign - 1)
		if padded > length-offset {
			return nil, errors.New("blob attribute padding exceeds parent")
		}
		offset += padded
	}
	return attributes, nil
}

func ubusAttributeBytes(attributes map[uint8][]byte, id uint8) ([]byte, bool) {
	value, ok := attributes[id]
	return value, ok
}

func ubusAttributeUint32(attributes map[uint8][]byte, id uint8) (uint32, bool) {
	value, ok := attributes[id]
	if !ok || len(value) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(value), true
}

func decodeBlobMessageList(raw []byte, table bool) (any, error) {
	if len(raw) == 0 {
		if table {
			return map[string]any{}, nil
		}
		return []any{}, nil
	}
	if table {
		result := make(map[string]any)
		for offset := 0; offset < len(raw); {
			attribute, consumed, err := decodeBlobMessageAttribute(raw[offset:])
			if err != nil {
				return nil, err
			}
			if attribute.name != "" {
				result[attribute.name] = attribute.value
			}
			offset += consumed
		}
		return result, nil
	}
	result := make([]any, 0)
	for offset := 0; offset < len(raw); {
		attribute, consumed, err := decodeBlobMessageAttribute(raw[offset:])
		if err != nil {
			return nil, err
		}
		result = append(result, attribute.value)
		offset += consumed
	}
	return result, nil
}

type decodedBlobMessageAttribute struct {
	name  string
	value any
}

func decodeBlobMessageAttribute(raw []byte) (decodedBlobMessageAttribute, int, error) {
	var decoded decodedBlobMessageAttribute
	if len(raw) < 4 {
		return decoded, 0, errors.New("short blobmsg attribute")
	}
	word := binary.BigEndian.Uint32(raw[:4])
	length := int(word & blobAttrLenMask)
	if length < 4 || length > len(raw) {
		return decoded, 0, errors.New("invalid blobmsg attribute length")
	}
	if word&blobAttrExt == 0 {
		return decoded, 0, errors.New("blobmsg attribute is not extended")
	}
	attributeType := uint8((word & blobAttrIDMask) >> 24)
	payload := raw[4:length]
	if len(payload) < 2 {
		return decoded, 0, errors.New("short blobmsg name header")
	}
	nameLength := int(binary.BigEndian.Uint16(payload[:2]))
	if nameLength < 0 || 2+nameLength+1 > len(payload) {
		return decoded, 0, errors.New("invalid blobmsg name length")
	}
	if payload[2+nameLength] != 0 {
		return decoded, 0, errors.New("unterminated blobmsg name")
	}
	decoded.name = string(payload[2 : 2+nameLength])
	// Match libubox blobmsg_hdrlen():
	// BLOBMSG_PADDING(sizeof(struct blobmsg_hdr) + namelen + 1),
	// where BLOBMSG_ALIGN=2 means align to 4 bytes.
	valueOffset := (2 + nameLength + 1 + blobMsgAlign - 1) &^ (blobMsgAlign - 1)
	if valueOffset > len(payload) {
		return decoded, 0, errors.New("blobmsg value offset exceeds attribute")
	}
	value := payload[valueOffset:]
	var err error
	switch attributeType {
	case blobMsgTypeArray:
		decoded.value, err = decodeBlobMessageList(value, false)
	case blobMsgTypeTable:
		decoded.value, err = decodeBlobMessageList(value, true)
	case blobMsgTypeString:
		decoded.value = strings.TrimSuffix(string(value), "\x00")
	case blobMsgTypeInt64:
		if len(value) != 8 {
			err = errors.New("invalid blobmsg int64 length")
		} else {
			decoded.value = binary.BigEndian.Uint64(value)
		}
	case blobMsgTypeInt32:
		if len(value) != 4 {
			err = errors.New("invalid blobmsg int32 length")
		} else {
			decoded.value = binary.BigEndian.Uint32(value)
		}
	case blobMsgTypeInt16:
		if len(value) != 2 {
			err = errors.New("invalid blobmsg int16 length")
		} else {
			decoded.value = binary.BigEndian.Uint16(value)
		}
	case blobMsgTypeInt8:
		if len(value) != 1 {
			err = errors.New("invalid blobmsg int8 length")
		} else {
			decoded.value = value[0] != 0
		}
	case blobMsgTypeDouble:
		if len(value) != 8 {
			err = errors.New("invalid blobmsg double length")
		} else {
			decoded.value = math.Float64frombits(binary.BigEndian.Uint64(value))
		}
	default:
		err = fmt.Errorf("unsupported blobmsg type %d", attributeType)
	}
	if err != nil {
		return decoded, 0, err
	}
	consumed := (length + blobAttrAlign - 1) &^ (blobAttrAlign - 1)
	if consumed > len(raw) {
		return decoded, 0, errors.New("blobmsg padding exceeds input")
	}
	return decoded, consumed, nil
}

func ubusSocketPath() string {
	if path := strings.TrimSpace(os.Getenv("UBUS_SOCKET")); path != "" {
		return path
	}
	return ubusSocketDefault
}
