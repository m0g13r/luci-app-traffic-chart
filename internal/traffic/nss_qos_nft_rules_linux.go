//go:build linux

package traffic

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"syscall"
)

const (
	nftMessageNewRule    = 6
	nftMessageNewSet     = 9
	nftMessageNewSetElem = 12

	nftaListElem = 1

	nftaRuleTable       = 1
	nftaRuleChain       = 2
	nftaRuleExpressions = 4

	nftaExprName    = 1
	nftaExprData    = 2
	nftaDataValue   = 1
	nftaDataVerdict = 2

	nftaVerdictCode  = 1
	nftaVerdictChain = 2

	nftaImmediateDReg = 1
	nftaImmediateData = 2

	nftaBitwiseSReg = 1
	nftaBitwiseDReg = 2
	nftaBitwiseLen  = 3
	nftaBitwiseMask = 4
	nftaBitwiseXor  = 5
	nftaBitwiseOp   = 6

	nftaCmpSReg = 1
	nftaCmpOp   = 2
	nftaCmpData = 3

	nftaPayloadDReg       = 1
	nftaPayloadBase       = 2
	nftaPayloadOffset     = 3
	nftaPayloadLen        = 4
	nftaPayloadSReg       = 5
	nftaPayloadCSumType   = 6
	nftaPayloadCSumOffset = 7

	nftaMetaDReg = 1
	nftaMetaKey  = 2
	nftaMetaSReg = 3

	nftaCTDReg = 1
	nftaCTKey  = 2
	nftaCTSReg = 4

	nftaSetTable   = 1
	nftaSetName    = 2
	nftaSetFlags   = 3
	nftaSetKeyType = 4
	nftaSetKeyLen  = 5
	nftaSetID      = 10

	nftaSetElemKey       = 1
	nftaSetElemListTable = 1
	nftaSetElemListSet   = 2
	nftaSetElemListElems = 3
	nftaSetElemListSetID = 4

	nftaLookupSet   = 1
	nftaLookupSReg  = 2
	nftaLookupSetID = 4

	nftSetConstant = 2

	nftRegVerdict = 0
	nftReg1       = 1

	nftMetaMark    = 3
	nftMetaNFProto = 15
	nftMetaL4Proto = 16
	nftCTMark      = 3

	nftPayloadTransportHeader = 2
	nftPayloadNetworkHeader   = 1
	nftPayloadCSumInet        = 1

	nfprotoIPv4 = 2
	nfprotoIPv6 = 10

	nftCmpEqual       = 0
	nftBitwiseMaskXor = 0

	nftVerdictGoto = -4
)

// nftPortClassifierSet is the native equivalent of one nft text rule's port
// set (one protocol, one direction, one QoS class). A named kernel set keeps
// the rule count small while preserving the original set membership semantics.
type nftPortClassifierSet struct {
	Name     string
	Protocol uint8
	Ports    []uint16
	Offset   uint32
	Class    uint8
	SetID    uint32
}

// parseNSSQoSPortSet expands the numeric syntax used by the existing nft text
// compiler. Only decimal ports and inclusive ranges are accepted.
func parseNSSQoSPortSet(raw string) ([]uint16, error) {
	text := strings.TrimSpace(raw)
	if strings.HasPrefix(text, "{") {
		if !strings.HasSuffix(text, "}") {
			return nil, fmt.Errorf("malformed port set %q", raw)
		}
		text = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(text, "{"), "}"))
	}
	if text == "" {
		return nil, fmt.Errorf("empty port set")
	}

	var ports []uint16
	for _, part := range strings.Split(text, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty element in port set %q", raw)
		}
		bounds := strings.Split(part, "-")
		if len(bounds) > 2 {
			return nil, fmt.Errorf("invalid port range %q", part)
		}
		start, err := parseNSSQoSPortNumber(bounds[0])
		if err != nil {
			return nil, err
		}
		end := start
		if len(bounds) == 2 {
			end, err = parseNSSQoSPortNumber(bounds[1])
			if err != nil {
				return nil, err
			}
		}
		if end < start {
			return nil, fmt.Errorf("descending port range %q", part)
		}
		for port := uint32(start); port <= uint32(end); port++ {
			ports = append(ports, uint16(port))
		}
	}
	return ports, nil
}

func parseNSSQoSPortNumber(raw string) (uint16, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return 0, fmt.Errorf("invalid port number %q", raw)
	}
	value, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || value == 0 {
		return 0, fmt.Errorf("invalid port number %q", raw)
	}
	return uint16(value), nil
}

func nssQoSNativePortClassifierSets() ([]nftPortClassifierSet, error) {
	sets := make([]nftPortClassifierSet, 0, len(nssQoSPortRuleGroups)*2)
	for groupIndex, group := range nssQoSPortRuleGroups {
		var protocol uint8
		switch group.Protocol {
		case "tcp":
			protocol = 6
		case "udp":
			protocol = 17
		default:
			return nil, fmt.Errorf("unsupported transport protocol %q", group.Protocol)
		}
		if group.Class == 0 || group.Class > 0x11 {
			return nil, fmt.Errorf("invalid QoS class mark %#x", group.Class)
		}
		ports, err := parseNSSQoSPortSet(group.Ports)
		if err != nil {
			return nil, fmt.Errorf("parse %s class %#x ports: %w", group.Protocol, group.Class, err)
		}
		for _, direction := range []struct {
			name   string
			offset uint32
		}{{name: "dport", offset: 2}, {name: "sport", offset: 0}} {
			sets = append(sets, nftPortClassifierSet{
				Name:     fmt.Sprintf("p%02d_%s_%s", groupIndex, group.Protocol, direction.name),
				Protocol: protocol,
				Ports:    append([]uint16(nil), ports...),
				Offset:   direction.offset,
				Class:    group.Class,
				SetID:    uint32(len(sets) + 1),
			})
		}
	}
	return sets, nil
}

// buildNSSQoSNativePortRulesBatch creates the named port sets, their elements,
// and one NFT_MSG_NEWRULE per original dport/sport set. The surrounding
// table/chains and the remaining classification/DSCP rules must be present
// before this partial builder can be used by an installer.
func buildNSSQoSNativePortRulesBatch() ([]byte, []uint32, error) {
	sets, err := nssQoSNativePortClassifierSets()
	if err != nil {
		return nil, nil, err
	}
	beginSeq := nextNFTSequence()
	batchData := appendNFTGenHeader(nil, 0, nfnetlinkSubsystemNFT)
	batch := buildRawNetlinkMessage(nfnetlinkBatchBegin, syscall.NLM_F_REQUEST, beginSeq, batchData)
	ackSequences := make([]uint32, 0, len(sets)*3)
	createFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_EXCL)
	appendFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_APPEND)

	// Create every set before adding elements or rules that reference it.
	for _, set := range sets {
		payload, err := buildNFTNewSetPayload("qos_custom", set.Name, set.SetID)
		if err != nil {
			return nil, nil, err
		}
		sequence := nextNFTSequence()
		batch = append(batch, buildRawNetlinkMessage((nfnetlinkSubsystemNFT<<8)|nftMessageNewSet, createFlags, sequence, payload)...)
		ackSequences = append(ackSequences, sequence)
	}
	for _, set := range sets {
		payload, err := buildNFTNewSetElemPayload("qos_custom", set.Name, set.Ports, set.SetID)
		if err != nil {
			return nil, nil, err
		}
		sequence := nextNFTSequence()
		flags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE)
		batch = append(batch, buildRawNetlinkMessage((nfnetlinkSubsystemNFT<<8)|nftMessageNewSetElem, flags, sequence, payload)...)
		ackSequences = append(ackSequences, sequence)
	}
	for _, set := range sets {
		expressions, err := buildNFTPortClassifierExpressions(set)
		if err != nil {
			return nil, nil, err
		}
		payload, err := buildNFTNewRulePayload("qos_custom", "qos_classify", expressions)
		if err != nil {
			return nil, nil, err
		}
		sequence := nextNFTSequence()
		batch = append(batch, buildRawNetlinkMessage((nfnetlinkSubsystemNFT<<8)|nftMessageNewRule, appendFlags, sequence, payload)...)
		ackSequences = append(ackSequences, sequence)
	}
	endSeq := nextNFTSequence()
	batch = append(batch, buildRawNetlinkMessage(nfnetlinkBatchEnd, syscall.NLM_F_REQUEST, endSeq, batchData)...)
	return batch, ackSequences, nil
}

func buildNFTNewSetPayload(table, name string, setIDs ...uint32) ([]byte, error) {
	if !validNFTTableName(table) || !validNFTTableName(name) || len(setIDs) > 1 {
		return nil, fmt.Errorf("invalid nftables table or set name")
	}
	payload := appendNFTGenHeader(nil, nfprotoInet, 0)
	payload = appendNetlinkAttribute(payload, nftaSetTable, append([]byte(table), 0))
	payload = appendNetlinkAttribute(payload, nftaSetName, append([]byte(name), 0))
	payload = appendNFTU32Attribute(payload, nftaSetFlags, nftSetConstant)
	payload = appendNFTU32Attribute(payload, nftaSetKeyType, 0) // NFT_DATA_VALUE
	payload = appendNFTU32Attribute(payload, nftaSetKeyLen, 2)  // network-order u16 port
	if len(setIDs) == 1 {
		if setIDs[0] == 0 {
			return nil, fmt.Errorf("nftables set %q has zero transaction ID", name)
		}
		payload = appendNFTU32Attribute(payload, nftaSetID, setIDs[0])
	}
	return payload, nil
}

func buildNFTNewSetElemPayload(table, setName string, ports []uint16, setIDs ...uint32) ([]byte, error) {
	if !validNFTTableName(table) || !validNFTTableName(setName) || len(setIDs) > 1 {
		return nil, fmt.Errorf("invalid nftables table or set name")
	}
	if len(setIDs) == 1 && setIDs[0] == 0 {
		return nil, fmt.Errorf("nftables set %q has zero transaction ID", setName)
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("nftables set %q must contain at least one port", setName)
	}
	elements := make([]byte, 0, len(ports)*16)
	for _, port := range ports {
		if port == 0 {
			return nil, fmt.Errorf("nftables set %q contains port zero", setName)
		}
		value := make([]byte, 2)
		binary.BigEndian.PutUint16(value, port)
		key := appendNetlinkAttribute(nil, nftaDataValue, value)
		elem := appendNetlinkAttribute(nil, nftaSetElemKey|nlaFlagNested, key)
		elements = appendNetlinkAttribute(elements, nftaListElem|nlaFlagNested, elem)
	}
	payload := appendNFTGenHeader(nil, nfprotoInet, 0)
	payload = appendNetlinkAttribute(payload, nftaSetElemListTable, append([]byte(table), 0))
	payload = appendNetlinkAttribute(payload, nftaSetElemListSet, append([]byte(setName), 0))
	if len(setIDs) == 1 {
		payload = appendNFTU32Attribute(payload, nftaSetElemListSetID, setIDs[0])
	}
	payload = appendNetlinkAttribute(payload, nftaSetElemListElems|nlaFlagNested, elements)
	return payload, nil
}

func buildNFTNewRulePayload(table, chain string, expressions [][]byte) ([]byte, error) {
	if !validNFTTableName(table) || !validNFTTableName(chain) {
		return nil, fmt.Errorf("invalid nftables table or chain name")
	}
	if len(expressions) == 0 {
		return nil, fmt.Errorf("nftables rule must contain at least one expression")
	}

	list := make([]byte, 0, len(expressions)*48)
	for _, expression := range expressions {
		if len(expression) == 0 {
			return nil, fmt.Errorf("nftables rule contains an empty expression")
		}
		list = appendNetlinkAttribute(list, nftaListElem|nlaFlagNested, expression)
	}
	payload := appendNFTGenHeader(nil, nfprotoInet, 0)
	payload = appendNetlinkAttribute(payload, nftaRuleTable, append([]byte(table), 0))
	payload = appendNetlinkAttribute(payload, nftaRuleChain, append([]byte(chain), 0))
	payload = appendNetlinkAttribute(payload, nftaRuleExpressions|nlaFlagNested, list)
	return payload, nil
}

func buildNFTPortClassifierExpressions(set nftPortClassifierSet) ([][]byte, error) {
	if set.Protocol != 6 && set.Protocol != 17 {
		return nil, fmt.Errorf("unsupported L4 protocol %d", set.Protocol)
	}
	if !validNFTTableName(set.Name) || len(set.Ports) == 0 || set.Class == 0 || set.Class > 0x11 {
		return nil, fmt.Errorf("invalid native port classifier set %q", set.Name)
	}
	if set.Offset != 0 && set.Offset != 2 {
		return nil, fmt.Errorf("invalid transport port offset %d", set.Offset)
	}

	protocol := []byte{set.Protocol}
	mask := []byte{0xff, 0xff, 0xff, 0x00}
	classXOR := []byte{0, 0, 0, set.Class}

	expressions := [][]byte{
		nftExprMetaLoad(nftMetaL4Proto, nftReg1),
		nftExprCompareEqual(nftReg1, protocol),
		nftExprPayloadLoad(nftPayloadTransportHeader, set.Offset, 2, nftReg1),
		nftExprLookup(set.Name, nftReg1, set.SetID),
		nftExprMetaLoad(nftMetaMark, nftReg1),
		nftExprBitwiseMaskXOR(nftReg1, nftReg1, 4, mask, classXOR),
		nftExprMetaStore(nftMetaMark, nftReg1),
		nftExprCTLoad(nftCTMark, nftReg1),
		nftExprBitwiseMaskXOR(nftReg1, nftReg1, 4, mask, classXOR),
		nftExprCTStore(nftCTMark, nftReg1),
		nftExprGotoChain("qos_dscp"),
	}
	return expressions, nil
}

// buildNFTConntrackMarkRestoreExpressions compiles one text-policy rule of
// the form:
//
//	ct mark & 0xff == <class> meta mark set (meta mark & 0xffffff00) | <class>
//
// The comparison deliberately masks the conntrack mark to its low byte. The
// packet mark update independently preserves its upper 24 bits, matching the
// existing mwan3/other-plugin mark-sharing contract.
func buildNFTConntrackMarkRestoreExpressions(class uint8) ([][]byte, error) {
	if class == 0 || class > 0x11 {
		return nil, fmt.Errorf("invalid conntrack QoS class mark %#x", class)
	}
	classValue := []byte{0, 0, 0, class}
	ctClassMask := []byte{0, 0, 0, 0xff}
	packetMarkMask := []byte{0xff, 0xff, 0xff, 0x00}

	expressions := [][]byte{
		nftExprCTLoad(nftCTMark, nftReg1),
		nftExprBitwiseMaskXOR(nftReg1, nftReg1, 4, ctClassMask, []byte{0, 0, 0, 0}),
		nftExprCompareEqual(nftReg1, classValue),
		nftExprMetaLoad(nftMetaMark, nftReg1),
		nftExprBitwiseMaskXOR(nftReg1, nftReg1, 4, packetMarkMask, classValue),
		nftExprMetaStore(nftMetaMark, nftReg1),
	}
	return expressions, nil
}

// buildNSSQoSNativeCTRestoreRulesBatch serializes the ordered conntrack-mark
// restore rules for all configured QoS classes. It is intentionally a
// stand-alone preparation batch: callers must combine it with table/chain,
// remaining classifier, hook, and DSCP operations before enabling the native
// installer.
func buildNSSQoSNativeCTRestoreRulesBatch() ([]byte, []uint32, error) {
	beginSeq := nextNFTSequence()
	batchData := appendNFTGenHeader(nil, 0, nfnetlinkSubsystemNFT)
	batch := buildRawNetlinkMessage(nfnetlinkBatchBegin, syscall.NLM_F_REQUEST, beginSeq, batchData)
	ackSequences := make([]uint32, 0, len(nssQoSClasses))
	flags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_APPEND)

	for _, class := range nssQoSClasses {
		value, err := strconv.ParseUint(class.Mark, 16, 8)
		if err != nil {
			return nil, nil, fmt.Errorf("parse QoS class mark %q: %w", class.Mark, err)
		}
		expressions, err := buildNFTConntrackMarkRestoreExpressions(uint8(value))
		if err != nil {
			return nil, nil, err
		}
		payload, err := buildNFTNewRulePayload("qos_custom", "qos_classify", expressions)
		if err != nil {
			return nil, nil, err
		}
		sequence := nextNFTSequence()
		batch = append(batch, buildRawNetlinkMessage((nfnetlinkSubsystemNFT<<8)|nftMessageNewRule, flags, sequence, payload)...)
		ackSequences = append(ackSequences, sequence)
	}

	endSeq := nextNFTSequence()
	batch = append(batch, buildRawNetlinkMessage(nfnetlinkBatchEnd, syscall.NLM_F_REQUEST, endSeq, batchData)...)
	return batch, ackSequences, nil
}

// buildNFTDSCPSetExpressions compiles one class/family variant of a DSCP
// update. IPv4 updates the TOS byte and asks the payload expression to repair
// the IPv4 header checksum. IPv6 updates the first 32-bit header word while
// preserving the version, ECN bits, and flow label.
func buildNFTDSCPSetExpressions(class nssQoSClass, family byte) ([][]byte, error) {
	markValue, err := strconv.ParseUint(class.Mark, 16, 8)
	if err != nil || markValue == 0 || markValue > 0x11 {
		return nil, fmt.Errorf("invalid DSCP class mark %q", class.Mark)
	}
	dscp, ok := nssQoSDSCPCode(class.DSCP)
	if !ok {
		return nil, fmt.Errorf("unsupported DSCP value %q for class %q", class.DSCP, class.Mark)
	}

	classValue := []byte{0, 0, 0, byte(markValue)}
	markMask := []byte{0, 0, 0, 0xff}
	expressions := [][]byte{
		nftExprMetaLoad(nftMetaMark, nftReg1),
		nftExprBitwiseMaskXOR(nftReg1, nftReg1, 4, markMask, []byte{0, 0, 0, 0}),
		nftExprCompareEqual(nftReg1, classValue),
		nftExprMetaLoad(nftMetaNFProto, nftReg1),
	}

	switch family {
	case nfprotoIPv4:
		expressions = append(expressions,
			nftExprCompareEqual(nftReg1, []byte{nfprotoIPv4}),
			nftExprPayloadLoad(nftPayloadNetworkHeader, 1, 1, nftReg1),
			nftExprBitwiseMaskXOR(nftReg1, nftReg1, 1, []byte{0x03}, []byte{dscp << 2}),
			nftExprPayloadStore(nftPayloadNetworkHeader, 1, 1, nftReg1, true),
		)
	case nfprotoIPv6:
		dscpWord := make([]byte, 4)
		binary.BigEndian.PutUint32(dscpWord, uint32(dscp)<<22)
		expressions = append(expressions,
			nftExprCompareEqual(nftReg1, []byte{nfprotoIPv6}),
			nftExprPayloadLoad(nftPayloadNetworkHeader, 0, 4, nftReg1),
			nftExprBitwiseMaskXOR(nftReg1, nftReg1, 4, []byte{0xf0, 0x3f, 0xff, 0xff}, dscpWord),
			nftExprPayloadStore(nftPayloadNetworkHeader, 0, 4, nftReg1, false),
		)
	default:
		return nil, fmt.Errorf("unsupported nftables network protocol family %d", family)
	}
	return expressions, nil
}

// nssQoSDSCPCode maps the nft textual DSCP names used by the policy compiler
// to their six-bit wire values (not the ECN-shifted TOS field value).
func nssQoSDSCPCode(name string) (uint8, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "ef":
		return 46, true
	case "af41":
		return 34, true
	case "cs4":
		return 32, true
	case "af21":
		return 18, true
	case "cs1":
		return 8, true
	case "cs0", "be":
		return 0, true
	case "af31":
		return 26, true
	case "af11":
		return 10, true
	case "cs2":
		return 16, true
	default:
		return 0, false
	}
}

// buildNSSQoSNativeDSCPRulesBatch builds one packet-header update rule for
// every configured class and address family. Rules are intentionally
// expanded per mark rather than using extra mark-sets, keeping the wire plan
// simple and directly comparable with the shared class table.
func buildNSSQoSNativeDSCPRulesBatch() ([]byte, []uint32, error) {
	beginSeq := nextNFTSequence()
	batchData := appendNFTGenHeader(nil, 0, nfnetlinkSubsystemNFT)
	batch := buildRawNetlinkMessage(nfnetlinkBatchBegin, syscall.NLM_F_REQUEST, beginSeq, batchData)
	ackSequences := make([]uint32, 0, len(nssQoSClasses)*2)
	flags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_APPEND)

	for _, class := range nssQoSClasses {
		for _, family := range []byte{nfprotoIPv4, nfprotoIPv6} {
			expressions, err := buildNFTDSCPSetExpressions(class, family)
			if err != nil {
				return nil, nil, err
			}
			payload, err := buildNFTNewRulePayload("qos_custom", "qos_dscp", expressions)
			if err != nil {
				return nil, nil, err
			}
			sequence := nextNFTSequence()
			batch = append(batch, buildRawNetlinkMessage((nfnetlinkSubsystemNFT<<8)|nftMessageNewRule, flags, sequence, payload)...)
			ackSequences = append(ackSequences, sequence)
		}
	}

	endSeq := nextNFTSequence()
	batch = append(batch, buildRawNetlinkMessage(nfnetlinkBatchEnd, syscall.NLM_F_REQUEST, endSeq, batchData)...)
	return batch, ackSequences, nil
}

func nftExpr(name string, attributes []byte) []byte {
	data := make([]byte, 0, len(name)+len(attributes)+16)
	data = appendNetlinkAttribute(data, nftaExprName, append([]byte(name), 0))
	data = appendNetlinkAttribute(data, nftaExprData|nlaFlagNested, attributes)
	return data
}

func nftExprMetaLoad(key, destination uint32) []byte {
	attrs := appendNFTU32Attribute(nil, nftaMetaDReg, destination)
	attrs = appendNFTU32Attribute(attrs, nftaMetaKey, key)
	return nftExpr("meta", attrs)
}

func nftExprMetaStore(key, source uint32) []byte {
	attrs := appendNFTU32Attribute(nil, nftaMetaSReg, source)
	attrs = appendNFTU32Attribute(attrs, nftaMetaKey, key)
	return nftExpr("meta", attrs)
}

func nftExprCTLoad(key, destination uint32) []byte {
	attrs := appendNFTU32Attribute(nil, nftaCTDReg, destination)
	attrs = appendNFTU32Attribute(attrs, nftaCTKey, key)
	return nftExpr("ct", attrs)
}

func nftExprCTStore(key, source uint32) []byte {
	attrs := appendNFTU32Attribute(nil, nftaCTSReg, source)
	attrs = appendNFTU32Attribute(attrs, nftaCTKey, key)
	return nftExpr("ct", attrs)
}

func nftExprPayloadLoad(base, offset, length, destination uint32) []byte {
	attrs := appendNFTU32Attribute(nil, nftaPayloadDReg, destination)
	attrs = appendNFTU32Attribute(attrs, nftaPayloadBase, base)
	attrs = appendNFTU32Attribute(attrs, nftaPayloadOffset, offset)
	attrs = appendNFTU32Attribute(attrs, nftaPayloadLen, length)
	return nftExpr("payload", attrs)
}

func nftExprPayloadStore(base, offset, length, source uint32, repairIPv4Checksum bool) []byte {
	attrs := appendNFTU32Attribute(nil, nftaPayloadSReg, source)
	attrs = appendNFTU32Attribute(attrs, nftaPayloadBase, base)
	attrs = appendNFTU32Attribute(attrs, nftaPayloadOffset, offset)
	attrs = appendNFTU32Attribute(attrs, nftaPayloadLen, length)
	if repairIPv4Checksum {
		attrs = appendNFTU32Attribute(attrs, nftaPayloadCSumType, nftPayloadCSumInet)
		attrs = appendNFTU32Attribute(attrs, nftaPayloadCSumOffset, 10)
	}
	return nftExpr("payload", attrs)
}

func nftExprCompareEqual(source uint32, value []byte) []byte {
	attrs := appendNFTU32Attribute(nil, nftaCmpSReg, source)
	attrs = appendNFTU32Attribute(attrs, nftaCmpOp, nftCmpEqual)
	data := appendNetlinkAttribute(nil, nftaDataValue, value)
	attrs = appendNetlinkAttribute(attrs, nftaCmpData|nlaFlagNested, data)
	return nftExpr("cmp", attrs)
}

func nftExprLookup(set string, source uint32, setIDs ...uint32) []byte {
	attrs := appendNetlinkAttribute(nil, nftaLookupSet, append([]byte(set), 0))
	attrs = appendNFTU32Attribute(attrs, nftaLookupSReg, source)
	if len(setIDs) == 1 && setIDs[0] != 0 {
		attrs = appendNFTU32Attribute(attrs, nftaLookupSetID, setIDs[0])
	}
	return nftExpr("lookup", attrs)
}

func nftExprBitwiseMaskXOR(source, destination, length uint32, mask, xor []byte) []byte {
	attrs := appendNFTU32Attribute(nil, nftaBitwiseSReg, source)
	attrs = appendNFTU32Attribute(attrs, nftaBitwiseDReg, destination)
	attrs = appendNFTU32Attribute(attrs, nftaBitwiseLen, length)
	maskData := appendNetlinkAttribute(nil, nftaDataValue, mask)
	attrs = appendNetlinkAttribute(attrs, nftaBitwiseMask|nlaFlagNested, maskData)
	xorData := appendNetlinkAttribute(nil, nftaDataValue, xor)
	attrs = appendNetlinkAttribute(attrs, nftaBitwiseXor|nlaFlagNested, xorData)
	attrs = appendNFTU32Attribute(attrs, nftaBitwiseOp, nftBitwiseMaskXor)
	return nftExpr("bitwise", attrs)
}

func nftExprGotoChain(chain string) []byte {
	verdict := appendNFTU32Attribute(nil, nftaVerdictCode, uint32(0xfffffffc))
	verdict = appendNetlinkAttribute(verdict, nftaVerdictChain, append([]byte(chain), 0))
	data := appendNetlinkAttribute(nil, nftaDataVerdict|nlaFlagNested, verdict)
	attrs := appendNFTU32Attribute(nil, nftaImmediateDReg, nftRegVerdict)
	attrs = appendNetlinkAttribute(attrs, nftaImmediateData|nlaFlagNested, data)
	return nftExpr("immediate", attrs)
}
