//go:build linux

package traffic

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

type nftTestAttrEntry struct {
	kind  uint16
	value []byte
}

func parseNFTTestAttributeEntries(t *testing.T, data []byte) []nftTestAttrEntry {
	t.Helper()
	var entries []nftTestAttrEntry
	for len(data) > 0 {
		if len(data) < 4 {
			t.Fatalf("truncated netlink attribute header: %d bytes", len(data))
		}
		length := int(hostNativeEndian.Uint16(data[:2]))
		kind := hostNativeEndian.Uint16(data[2:4])
		if length < 4 || length > len(data) {
			t.Fatalf("invalid netlink attribute length %d for %d remaining bytes", length, len(data))
		}
		entries = append(entries, nftTestAttrEntry{
			kind:  kind,
			value: append([]byte(nil), data[4:length]...),
		})
		padded := (length + 3) &^ 3
		if padded > len(data) {
			t.Fatalf("invalid netlink attribute padding length %d", padded)
		}
		data = data[padded:]
	}
	return entries
}

func findNFTTestAttribute(t *testing.T, entries []nftTestAttrEntry, kind uint16) []byte {
	t.Helper()
	for _, entry := range entries {
		if entry.kind == kind {
			return entry.value
		}
	}
	t.Fatalf("attribute %#x not found in %#v", kind, entries)
	return nil
}

func TestParseNSSQoSPortSet(t *testing.T) {
	cases := []struct {
		input string
		want  []uint16
		bad   bool
	}{
		{input: "443", want: []uint16{443}},
		{input: "{ 80, 443, 8080-8082 }", want: []uint16{80, 443, 8080, 8081, 8082}},
		{input: "{ 1-3, 65535 }", want: []uint16{1, 2, 3, 65535}},
		{input: "", bad: true},
		{input: "{ 80, }", bad: true},
		{input: "0", bad: true},
		{input: "65536", bad: true},
		{input: "10-9", bad: true},
		{input: "1-2-3", bad: true},
		{input: "x", bad: true},
	}
	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			got, err := parseNSSQoSPortSet(tc.input)
			if tc.bad {
				if err == nil {
					t.Fatalf("parseNSSQoSPortSet(%q) unexpectedly succeeded: %v", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("ports = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNSSQoSNativePortRulePlanMatchesTextPolicy(t *testing.T) {
	cfg := nssQoSRuleConfig{Interfaces: []string{"eth0"}}
	policy, err := buildNSSQoSNFT(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range nssQoSPortRuleGroups {
		class := fmt.Sprintf("0x%x", group.Class)
		for _, direction := range []string{"dport", "sport"} {
			want := fmt.Sprintf("%s %s %s %s", group.Protocol, direction, group.Ports, qosSet(class))
			if !containsLine(policy, want) {
				t.Errorf("generated nft policy is missing shared port group %q", want)
			}
		}
	}

	sets, err := nssQoSNativePortClassifierSets()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(sets), len(nssQoSPortRuleGroups)*2; got != want {
		t.Fatalf("native port sets = %d, want %d (dport + sport per group)", got, want)
	}
	index := 0
	for groupIndex, group := range nssQoSPortRuleGroups {
		ports, err := parseNSSQoSPortSet(group.Ports)
		if err != nil {
			t.Fatal(err)
		}
		for _, direction := range []struct {
			name   string
			offset uint32
		}{{name: "dport", offset: 2}, {name: "sport", offset: 0}} {
			set := sets[index]
			wantName := fmt.Sprintf("p%02d_%s_%s", groupIndex, group.Protocol, direction.name)
			if set.Name != wantName || set.Offset != direction.offset || set.Class != group.Class {
				t.Fatalf("native set %d = %+v, want name=%s offset=%d class=%#x", index, set, wantName, direction.offset, group.Class)
			}
			if fmt.Sprint(set.Ports) != fmt.Sprint(ports) {
				t.Fatalf("native set %q ports = %v, want %v", set.Name, set.Ports, ports)
			}
			index++
		}
	}

}

func containsLine(text, want string) bool {
	for _, line := range stringsSplitLines(text) {
		if line == "        "+want {
			return true
		}
	}
	return false
}

func stringsSplitLines(text string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(text); i++ {
		if text[i] == '\n' {
			lines = append(lines, text[start:i])
			start = i + 1
		}
	}
	if start < len(text) {
		lines = append(lines, text[start:])
	}
	return lines
}

func TestBuildNFTPortClassifierRuleEncodesMatchMarkAndGoto(t *testing.T) {
	set := nftPortClassifierSet{Name: "p00_tcp_dport", Protocol: 6, Ports: []uint16{443}, Offset: 2, Class: 4, SetID: 8}
	expressions, err := buildNFTPortClassifierExpressions(set)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(expressions), 11; got != want {
		t.Fatalf("expression count = %d, want %d", got, want)
	}

	var names []string
	var dataAttrs [][]nftTestAttrEntry
	for _, expression := range expressions {
		attrs := parseNFTTestAttributeEntries(t, expression)
		name := string(findNFTTestAttribute(t, attrs, nftaExprName))
		names = append(names, name[:len(name)-1])
		data := findNFTTestAttribute(t, attrs, nftaExprData|nlaFlagNested)
		dataAttrs = append(dataAttrs, parseNFTTestAttributeEntries(t, data))
	}
	wantNames := []string{"meta", "cmp", "payload", "lookup", "meta", "bitwise", "meta", "ct", "bitwise", "ct", "immediate"}
	if fmt.Sprint(names) != fmt.Sprint(wantNames) {
		t.Fatalf("expression sequence = %v, want %v", names, wantNames)
	}

	metaLoad := dataAttrs[0]
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, metaLoad, nftaMetaKey)); got != nftMetaL4Proto {
		t.Fatalf("first meta key = %d, want NFT_META_L4PROTO", got)
	}
	protocolData := findNFTTestAttribute(t, dataAttrs[1], nftaCmpData|nlaFlagNested)
	protocolValue := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, protocolData), nftaDataValue)
	if fmt.Sprint(protocolValue) != "[6]" {
		t.Fatalf("protocol compare value = %v, want [6]", protocolValue)
	}
	payload := dataAttrs[2]
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, payload, nftaPayloadBase)); got != nftPayloadTransportHeader {
		t.Fatalf("payload base = %d, want transport header", got)
	}
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, payload, nftaPayloadOffset)); got != 2 {
		t.Fatalf("payload offset = %d, want destination port offset 2", got)
	}
	lookup := dataAttrs[3]
	if got := string(findNFTTestAttribute(t, lookup, nftaLookupSet)); got != "p00_tcp_dport\x00" {
		t.Fatalf("lookup set = %q, want p00_tcp_dport", got)
	}
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, lookup, nftaLookupSReg)); got != nftReg1 {
		t.Fatalf("lookup source register = %d, want NFT_REG_1", got)
	}
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, lookup, nftaLookupSetID)); got != set.SetID {
		t.Fatalf("lookup set ID = %d, want %d", got, set.SetID)
	}
	bitwise := dataAttrs[5]
	maskData := findNFTTestAttribute(t, bitwise, nftaBitwiseMask|nlaFlagNested)
	mask := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, maskData), nftaDataValue)
	if fmt.Sprint(mask) != "[255 255 255 0]" {
		t.Fatalf("packet mark mask = %v, want [255 255 255 0]", mask)
	}
	xorData := findNFTTestAttribute(t, bitwise, nftaBitwiseXor|nlaFlagNested)
	xor := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, xorData), nftaDataValue)
	if fmt.Sprint(xor) != "[0 0 0 4]" {
		t.Fatalf("class mark XOR = %v, want low byte 4", xor)
	}
	ctLoad := dataAttrs[7]
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, ctLoad, nftaCTKey)); got != nftCTMark {
		t.Fatalf("conntrack load key = %d, want NFT_CT_MARK", got)
	}
	ctStore := dataAttrs[9]
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, ctStore, nftaCTSReg)); got != nftReg1 {
		t.Fatalf("conntrack store source register = %d, want NFT_REG_1", got)
	}

	immediate := dataAttrs[10]
	verdictData := findNFTTestAttribute(t, immediate, nftaImmediateData|nlaFlagNested)
	verdict := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, verdictData), nftaDataVerdict|nlaFlagNested)
	verdictAttrs := parseNFTTestAttributeEntries(t, verdict)
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, verdictAttrs, nftaVerdictCode)); got != uint32(0xfffffffc) {
		t.Fatalf("verdict code = %#x, want NFT_GOTO", got)
	}
	if got := string(findNFTTestAttribute(t, verdictAttrs, nftaVerdictChain)); got != "qos_dscp\x00" {
		t.Fatalf("verdict chain = %q, want qos_dscp", got)
	}
}

func TestBuildNFTConntrackMarkRestoreExpressionsPreserveSharedMarkBits(t *testing.T) {
	expressions, err := buildNFTConntrackMarkRestoreExpressions(4)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(expressions), 6; got != want {
		t.Fatalf("expression count = %d, want %d", got, want)
	}

	wantNames := []string{"ct", "bitwise", "cmp", "meta", "bitwise", "meta"}
	for i, expression := range expressions {
		attrs := parseNFTTestAttributeEntries(t, expression)
		name := string(findNFTTestAttribute(t, attrs, nftaExprName))
		if got := name[:len(name)-1]; got != wantNames[i] {
			t.Fatalf("expression %d name = %q, want %q", i, got, wantNames[i])
		}
	}

	ctAttrs := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t,
		parseNFTTestAttributeEntries(t, expressions[0]), nftaExprData|nlaFlagNested))
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, ctAttrs, nftaCTKey)); got != nftCTMark {
		t.Fatalf("conntrack key = %d, want NFT_CT_MARK", got)
	}

	ctMaskAttrs := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t,
		parseNFTTestAttributeEntries(t, expressions[1]), nftaExprData|nlaFlagNested))
	ctMaskData := findNFTTestAttribute(t, ctMaskAttrs, nftaBitwiseMask|nlaFlagNested)
	ctMask := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, ctMaskData), nftaDataValue)
	if fmt.Sprint(ctMask) != "[0 0 0 255]" {
		t.Fatalf("conntrack low-byte mask = %v, want [0 0 0 255]", ctMask)
	}
	compareAttrs := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t,
		parseNFTTestAttributeEntries(t, expressions[2]), nftaExprData|nlaFlagNested))
	compareData := findNFTTestAttribute(t, compareAttrs, nftaCmpData|nlaFlagNested)
	compareValue := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, compareData), nftaDataValue)
	if fmt.Sprint(compareValue) != "[0 0 0 4]" {
		t.Fatalf("conntrack mark comparison = %v, want class 4", compareValue)
	}

	packetMaskAttrs := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t,
		parseNFTTestAttributeEntries(t, expressions[4]), nftaExprData|nlaFlagNested))
	packetMaskData := findNFTTestAttribute(t, packetMaskAttrs, nftaBitwiseMask|nlaFlagNested)
	packetMask := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, packetMaskData), nftaDataValue)
	if fmt.Sprint(packetMask) != "[255 255 255 0]" {
		t.Fatalf("packet mark preservation mask = %v, want [255 255 255 0]", packetMask)
	}
	packetXORData := findNFTTestAttribute(t, packetMaskAttrs, nftaBitwiseXor|nlaFlagNested)
	packetXOR := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, packetXORData), nftaDataValue)
	if fmt.Sprint(packetXOR) != "[0 0 0 4]" {
		t.Fatalf("packet mark class value = %v, want low byte 4", packetXOR)
	}

	metaStoreAttrs := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t,
		parseNFTTestAttributeEntries(t, expressions[5]), nftaExprData|nlaFlagNested))
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, metaStoreAttrs, nftaMetaSReg)); got != nftReg1 {
		t.Fatalf("meta store source register = %d, want NFT_REG_1", got)
	}
	if _, err := buildNFTConntrackMarkRestoreExpressions(0); err == nil {
		t.Fatal("zero class mark unexpectedly accepted")
	}
	if _, err := buildNFTConntrackMarkRestoreExpressions(0x12); err == nil {
		t.Fatal("class mark above configured range unexpectedly accepted")
	}
}

func TestBuildNSSQoSNativeCTRestoreRulesBatchMatchesTextPolicy(t *testing.T) {
	batch, ackSequences, err := buildNSSQoSNativeCTRestoreRulesBatch()
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		t.Fatalf("parse conntrack restore batch: %v", err)
	}
	if got, want := len(messages), len(nssQoSClasses)+2; got != want {
		t.Fatalf("batch message count = %d, want %d", got, want)
	}
	if got, want := len(ackSequences), len(nssQoSClasses); got != want {
		t.Fatalf("ACK sequence count = %d, want %d", got, want)
	}
	if messages[0].Header.Type != nfnetlinkBatchBegin || messages[len(messages)-1].Header.Type != nfnetlinkBatchEnd {
		t.Fatal("conntrack restore batch is missing begin/end control messages")
	}
	wantFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_APPEND)
	textRules := nssQoSCtRestoreRules()
	for i, class := range nssQoSClasses {
		message := messages[i+1]
		if message.Header.Type != nfnetlinkSubsystemNFT<<8|nftMessageNewRule || message.Header.Flags != wantFlags {
			t.Fatalf("restore rule %d header type/flags = %#x/%#x", i, message.Header.Type, message.Header.Flags)
		}
		attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
		if got := string(findNFTTestAttribute(t, attrs, nftaRuleTable)); got != "qos_custom\x00" {
			t.Errorf("restore rule %d table = %q", i, got)
		}
		if got := string(findNFTTestAttribute(t, attrs, nftaRuleChain)); got != "qos_classify\x00" {
			t.Errorf("restore rule %d chain = %q", i, got)
		}
		expressionList := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t, attrs, nftaRuleExpressions|nlaFlagNested))
		if got, want := len(expressionList), 6; got != want {
			t.Errorf("restore rule %d has %d expressions, want %d", i, got, want)
			continue
		}
		cmpAttrs := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t,
			parseNFTTestAttributeEntries(t, expressionList[2].value), nftaExprData|nlaFlagNested))
		cmpData := findNFTTestAttribute(t, cmpAttrs, nftaCmpData|nlaFlagNested)
		cmpValue := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, cmpData), nftaDataValue)
		if len(cmpValue) != 4 || cmpValue[3] != mustParseNSSQoSClassByte(t, class.Mark) {
			t.Errorf("restore rule %d comparison = %v, expected class 0x%s", i, cmpValue, class.Mark)
		}
		wantText := "ct mark & 0xff == 0x" + class.Mark + " " + qosMetaMarkSet("0x"+class.Mark)
		if i >= len(textRules) || textRules[i] != wantText {
			t.Errorf("text restore rule %d = %q, want %q", i, textRules[i], wantText)
		}
		if ackSequences[i] != message.Header.Seq {
			t.Errorf("ACK sequence %d = %d, rule sequence = %d", i, ackSequences[i], message.Header.Seq)
		}
	}
}

func TestBuildNFTDSCPSetExpressionsEncodeIPv4AndIPv6(t *testing.T) {
	wantCodes := map[string]uint8{
		"ef": 46, "af41": 34, "cs4": 32, "af21": 18, "cs1": 8,
		"cs0": 0, "af31": 26, "af11": 10, "cs2": 16,
	}
	for _, class := range nssQoSClasses {
		got, ok := nssQoSDSCPCode(class.DSCP)
		if want, exists := wantCodes[class.DSCP]; !exists || !ok || got != want {
			t.Errorf("DSCP mapping for class mark %s (%s) = %d, %v; want %d, true", class.Mark, class.DSCP, got, ok, want)
		}
	}
	class := nssQoSClass{Mark: "4", DSCP: "af21"}
	dscp, ok := nssQoSDSCPCode(class.DSCP)
	if !ok || dscp != 18 {
		t.Fatalf("DSCP code for %q = %d, %v; want 18, true", class.DSCP, dscp, ok)
	}

	for _, tc := range []struct {
		name       string
		family     byte
		loadOffset uint32
		loadLen    uint32
		mask       []byte
		xor        []byte
	}{
		{name: "ipv4", family: nfprotoIPv4, loadOffset: 1, loadLen: 1, mask: []byte{0x03}, xor: []byte{dscp << 2}},
		{name: "ipv6", family: nfprotoIPv6, loadOffset: 0, loadLen: 4, mask: []byte{0xf0, 0x3f, 0xff, 0xff}, xor: nftDSCPIPv6Word(dscp)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expressions, err := buildNFTDSCPSetExpressions(class, tc.family)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := len(expressions), 8; got != want {
				t.Fatalf("expression count = %d, want %d", got, want)
			}
			wantNames := []string{"meta", "bitwise", "cmp", "meta", "cmp", "payload", "bitwise", "payload"}
			for i, expression := range expressions {
				attrs := parseNFTTestAttributeEntries(t, expression)
				name := string(findNFTTestAttribute(t, attrs, nftaExprName))
				if got := name[:len(name)-1]; got != wantNames[i] {
					t.Fatalf("expression %d name = %q, want %q", i, got, wantNames[i])
				}
			}

			markCmpAttrs := nftTestExpressionData(t, expressions[2])
			markCmpData := findNFTTestAttribute(t, markCmpAttrs, nftaCmpData|nlaFlagNested)
			markCmp := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, markCmpData), nftaDataValue)
			if fmt.Sprint(markCmp) != "[0 0 0 4]" {
				t.Fatalf("class mark comparison = %v, want [0 0 0 4]", markCmp)
			}
			familyCmpAttrs := nftTestExpressionData(t, expressions[4])
			familyCmpData := findNFTTestAttribute(t, familyCmpAttrs, nftaCmpData|nlaFlagNested)
			familyCmp := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, familyCmpData), nftaDataValue)
			if len(familyCmp) != 1 || familyCmp[0] != tc.family {
				t.Fatalf("network family comparison = %v, want [%d]", familyCmp, tc.family)
			}

			loadAttrs := nftTestExpressionData(t, expressions[5])
			if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, loadAttrs, nftaPayloadBase)); got != nftPayloadNetworkHeader {
				t.Fatalf("payload load base = %d, want network header", got)
			}
			if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, loadAttrs, nftaPayloadOffset)); got != tc.loadOffset {
				t.Fatalf("payload load offset = %d, want %d", got, tc.loadOffset)
			}
			if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, loadAttrs, nftaPayloadLen)); got != tc.loadLen {
				t.Fatalf("payload load length = %d, want %d", got, tc.loadLen)
			}

			bitwiseAttrs := nftTestExpressionData(t, expressions[6])
			maskData := findNFTTestAttribute(t, bitwiseAttrs, nftaBitwiseMask|nlaFlagNested)
			mask := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, maskData), nftaDataValue)
			if fmt.Sprint(mask) != fmt.Sprint(tc.mask) {
				t.Fatalf("DSCP preserve mask = %v, want %v", mask, tc.mask)
			}
			xorData := findNFTTestAttribute(t, bitwiseAttrs, nftaBitwiseXor|nlaFlagNested)
			xor := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, xorData), nftaDataValue)
			if fmt.Sprint(xor) != fmt.Sprint(tc.xor) {
				t.Fatalf("DSCP write value = %v, want %v", xor, tc.xor)
			}

			storeAttrs := nftTestExpressionData(t, expressions[7])
			if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, storeAttrs, nftaPayloadSReg)); got != nftReg1 {
				t.Fatalf("payload store source register = %d, want NFT_REG_1", got)
			}
			if tc.family == nfprotoIPv4 {
				if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, storeAttrs, nftaPayloadCSumType)); got != nftPayloadCSumInet {
					t.Fatalf("IPv4 checksum type = %d, want INET", got)
				}
				if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, storeAttrs, nftaPayloadCSumOffset)); got != 10 {
					t.Fatalf("IPv4 checksum offset = %d, want 10", got)
				}
			} else {
				for _, attr := range []uint16{nftaPayloadCSumType, nftaPayloadCSumOffset} {
					if nftTestHasAttribute(storeAttrs, attr) {
						t.Errorf("IPv6 payload store unexpectedly contains checksum attribute %#x", attr)
					}
				}
			}
		})
	}

	if _, err := buildNFTDSCPSetExpressions(class, 7); err == nil {
		t.Fatal("unsupported network protocol family unexpectedly accepted")
	}
	if _, err := buildNFTDSCPSetExpressions(nssQoSClass{Mark: "4", DSCP: "unknown"}, nfprotoIPv4); err == nil {
		t.Fatal("unknown DSCP name unexpectedly accepted")
	}
}

func TestBuildNSSQoSNativeDSCPRulesBatchMatchesClassTable(t *testing.T) {
	batch, ackSequences, err := buildNSSQoSNativeDSCPRulesBatch()
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		t.Fatalf("parse DSCP rule batch: %v", err)
	}
	wantRules := len(nssQoSClasses) * 2
	if got, want := len(messages), wantRules+2; got != want {
		t.Fatalf("DSCP batch message count = %d, want %d", got, want)
	}
	if got, want := len(ackSequences), wantRules; got != want {
		t.Fatalf("DSCP ACK sequence count = %d, want %d", got, want)
	}
	if messages[0].Header.Type != nfnetlinkBatchBegin || messages[len(messages)-1].Header.Type != nfnetlinkBatchEnd {
		t.Fatal("DSCP batch is missing begin/end control messages")
	}
	wantFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_APPEND)
	index := 0
	for ruleIndex := 0; ruleIndex < wantRules; ruleIndex++ {
		class := nssQoSClasses[ruleIndex/2]
		family := []byte{nfprotoIPv4, nfprotoIPv6}[ruleIndex%2]
		message := messages[index+1]
		if message.Header.Type != nfnetlinkSubsystemNFT<<8|nftMessageNewRule || message.Header.Flags != wantFlags {
			t.Fatalf("DSCP rule %d header type/flags = %#x/%#x", index, message.Header.Type, message.Header.Flags)
		}
		attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
		if got := string(findNFTTestAttribute(t, attrs, nftaRuleChain)); got != "qos_dscp\x00" {
			t.Errorf("DSCP rule %d chain = %q, want qos_dscp", index, got)
		}
		expressions := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t, attrs, nftaRuleExpressions|nlaFlagNested))
		if got, want := len(expressions), 8; got != want {
			t.Errorf("DSCP rule %d expression count = %d, want %d", index, got, want)
		} else {
			classData := nftTestExpressionData(t, expressions[2].value)
			classCmp := findNFTTestAttribute(t, classData, nftaCmpData|nlaFlagNested)
			classValue := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, classCmp), nftaDataValue)
			wantClass := mustParseNSSQoSClassByte(t, class.Mark)
			if len(classValue) != 4 || classValue[3] != wantClass {
				t.Errorf("DSCP rule %d mark compare = %v, want class %#x", index, classValue, wantClass)
			}
			familyData := nftTestExpressionData(t, expressions[4].value)
			familyCmp := findNFTTestAttribute(t, familyData, nftaCmpData|nlaFlagNested)
			familyValue := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, familyCmp), nftaDataValue)
			if len(familyValue) != 1 || familyValue[0] != family {
				t.Errorf("DSCP rule %d family compare = %v, want [%d]", index, familyValue, family)
			}
			dscp, ok := nssQoSDSCPCode(class.DSCP)
			if !ok {
				t.Fatalf("unknown DSCP value %q in shared class table", class.DSCP)
			}
			bitwiseData := nftTestExpressionData(t, expressions[6].value)
			xorData := findNFTTestAttribute(t, bitwiseData, nftaBitwiseXor|nlaFlagNested)
			xorValue := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, xorData), nftaDataValue)
			wantXOR := []byte{dscp << 2}
			if family == nfprotoIPv6 {
				wantXOR = nftDSCPIPv6Word(dscp)
			}
			if fmt.Sprint(xorValue) != fmt.Sprint(wantXOR) {
				t.Errorf("DSCP rule %d write value = %v, want %v", index, xorValue, wantXOR)
			}
		}
		if ackSequences[index] != message.Header.Seq {
			t.Errorf("DSCP ACK sequence %d = %d, rule sequence = %d", index, ackSequences[index], message.Header.Seq)
		}
		index++
	}

	policy := nssQoSDscpRules()
	for _, class := range nssQoSClasses {
		var marks []string
		for _, candidate := range nssQoSClasses {
			if candidate.DSCP == class.DSCP {
				marks = append(marks, "0x"+candidate.Mark)
			}
		}
		markSet := strings.Join(marks, ", ")
		wantIPv4 := "meta mark & 0xff == { " + markSet + " } meta nfproto ipv4 ip dscp set " + class.DSCP
		wantIPv6 := "meta mark & 0xff == { " + markSet + " } meta nfproto ipv6 ip6 dscp set " + class.DSCP
		if !containsExactString(policy, wantIPv4) {
			t.Errorf("text DSCP policy is missing class group rule %q", wantIPv4)
		}
		if !containsExactString(policy, wantIPv6) {
			t.Errorf("text DSCP policy is missing class group rule %q", wantIPv6)
		}
	}
}

func containsExactString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func nftTestExpressionData(t *testing.T, expression []byte) []nftTestAttrEntry {
	t.Helper()
	attrs := parseNFTTestAttributeEntries(t, expression)
	return parseNFTTestAttributeEntries(t, findNFTTestAttribute(t, attrs, nftaExprData|nlaFlagNested))
}

func nftTestHasAttribute(entries []nftTestAttrEntry, kind uint16) bool {
	for _, entry := range entries {
		if entry.kind == kind {
			return true
		}
	}
	return false
}

func nftDSCPIPv6Word(dscp uint8) []byte {
	value := make([]byte, 4)
	binary.BigEndian.PutUint32(value, uint32(dscp)<<22)
	return value
}

func mustParseNSSQoSClassByte(t *testing.T, raw string) byte {
	t.Helper()
	value, err := strconv.ParseUint(raw, 16, 8)
	if err != nil {
		t.Fatalf("parse class byte %q: %v", raw, err)
	}
	return byte(value)
}

func TestBuildNFTNewRulePayloadRequiresExpressions(t *testing.T) {
	if _, err := buildNFTNewRulePayload("qos_custom", "qos_classify", nil); err == nil {
		t.Fatal("empty rule expression list unexpectedly accepted")
	}
	if _, err := buildNFTNewRulePayload("bad/name", "qos_classify", [][]byte{{1}}); err == nil {
		t.Fatal("invalid table name unexpectedly accepted")
	}
}

func TestBuildNSSQoSNativePortRulesBatch(t *testing.T) {
	batch, ackSequences, err := buildNSSQoSNativePortRulesBatch()
	if err != nil {
		t.Fatal(err)
	}
	sets, err := nssQoSNativePortClassifierSets()
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		t.Fatalf("parse native port-rule batch: %v", err)
	}
	if got, want := len(messages), len(sets)*3+2; got != want {
		t.Fatalf("batch message count = %d, want %d (begin + sets + elements + rules + end)", got, want)
	}
	if got, want := len(ackSequences), len(sets)*3; got != want {
		t.Fatalf("ACK sequence count = %d, want %d", got, want)
	}
	if messages[0].Header.Type != nfnetlinkBatchBegin || messages[len(messages)-1].Header.Type != nfnetlinkBatchEnd {
		t.Fatal("native port-rule batch is missing begin/end control messages")
	}
	wantSetFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_EXCL)
	wantElemFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE)
	wantRuleFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_APPEND)
	for i, set := range sets {
		message := messages[i+1]
		if message.Header.Type != nfnetlinkSubsystemNFT<<8|nftMessageNewSet || message.Header.Flags != wantSetFlags {
			t.Fatalf("set %d header type/flags = %#x/%#x", i, message.Header.Type, message.Header.Flags)
		}
		attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
		if got := string(findNFTTestAttribute(t, attrs, nftaSetName)); got != set.Name+"\x00" {
			t.Errorf("set %d name = %q, want %q", i, got, set.Name)
		}
		if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, attrs, nftaSetKeyLen)); got != 2 {
			t.Errorf("set %q key length = %d, want 2", set.Name, got)
		}
		if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, attrs, nftaSetFlags)); got != nftSetConstant {
			t.Errorf("set %q flags = %#x, want NFT_SET_CONSTANT", set.Name, got)
		}
		if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, attrs, nftaSetKeyType)); got != 0 {
			t.Errorf("set %q key type = %d, want NFT_DATA_VALUE", set.Name, got)
		}
		if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, attrs, nftaSetID)); got != set.SetID || got == 0 {
			t.Errorf("set %q transaction ID = %d, want %d", set.Name, got, set.SetID)
		}
	}
	for i, set := range sets {
		message := messages[len(sets)+i+1]
		if message.Header.Type != nfnetlinkSubsystemNFT<<8|nftMessageNewSetElem || message.Header.Flags != wantElemFlags {
			t.Fatalf("set elements %d header type/flags = %#x/%#x", i, message.Header.Type, message.Header.Flags)
		}
		attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
		if got := string(findNFTTestAttribute(t, attrs, nftaSetElemListSet)); got != set.Name+"\x00" {
			t.Errorf("set element list %d set name = %q, want %q", i, got, set.Name)
		}
		if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, attrs, nftaSetElemListSetID)); got != set.SetID {
			t.Errorf("set element list %d transaction ID = %d, want %d", i, got, set.SetID)
		}
		elements := findNFTTestAttribute(t, attrs, nftaSetElemListElems|nlaFlagNested)
		entries := parseNFTTestAttributeEntries(t, elements)
		if got, want := len(entries), len(set.Ports); got != want {
			t.Errorf("set %q has %d elements, want %d", set.Name, got, want)
		}
		if len(entries) != 0 {
			elemAttrs := parseNFTTestAttributeEntries(t, entries[0].value)
			keyData := findNFTTestAttribute(t, elemAttrs, nftaSetElemKey|nlaFlagNested)
			keyValue := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, keyData), nftaDataValue)
			if len(keyValue) != 2 || binary.BigEndian.Uint16(keyValue) != set.Ports[0] {
				t.Errorf("set %q first key = %v, want network-order %d", set.Name, keyValue, set.Ports[0])
			}
		}
	}
	for i, message := range messages[2*len(sets)+1 : len(messages)-1] {
		if message.Header.Type != nfnetlinkSubsystemNFT<<8|nftMessageNewRule || message.Header.Flags != wantRuleFlags {
			t.Fatalf("rule %d header type/flags = %#x/%#x", i, message.Header.Type, message.Header.Flags)
		}
		attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
		if got := string(findNFTTestAttribute(t, attrs, nftaRuleTable)); got != "qos_custom\x00" {
			t.Errorf("rule %d table = %q", i, got)
		}
		if got := string(findNFTTestAttribute(t, attrs, nftaRuleChain)); got != "qos_classify\x00" {
			t.Errorf("rule %d chain = %q", i, got)
		}
		if _, ok := findOptionalNFTTestAttribute(attrs, nftaRuleExpressions|nlaFlagNested); !ok {
			t.Errorf("rule %d has no nested expression list", i)
		}
	}
	seen := make(map[uint32]bool, len(ackSequences))
	for _, seq := range ackSequences {
		if seq == 0 || seen[seq] {
			t.Errorf("invalid or duplicate rule ACK sequence %d", seq)
		}
		seen[seq] = true
	}

}

func findOptionalNFTTestAttribute(entries []nftTestAttrEntry, kind uint16) ([]byte, bool) {
	for _, entry := range entries {
		if entry.kind == kind {
			return entry.value, true
		}
	}
	return nil, false
}

func TestBuildNFTBulkDemotionExpressions(t *testing.T) {
	const threshold = uint64(314572800)
	expressions, err := buildNFTBulkDemotionExpressions(17, 7, threshold)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(expressions), 13; got != want {
		t.Fatalf("bulk-demotion expression count = %d, want %d", got, want)
	}
	var names []string
	var data [][]nftTestAttrEntry
	for _, expression := range expressions {
		attrs := parseNFTTestAttributeEntries(t, expression)
		name := string(findNFTTestAttribute(t, attrs, nftaExprName))
		names = append(names, name[:len(name)-1])
		data = append(data, parseNFTTestAttributeEntries(t, findNFTTestAttribute(t, attrs, nftaExprData|nlaFlagNested)))
	}
	wantNames := []string{"meta", "cmp", "meta", "bitwise", "cmp", "ct", "cmp", "meta", "bitwise", "meta", "ct", "bitwise", "ct"}
	if fmt.Sprint(names) != fmt.Sprint(wantNames) {
		t.Fatalf("bulk-demotion expression sequence = %v, want %v", names, wantNames)
	}

	protocolData := findNFTTestAttribute(t, data[1], nftaCmpData|nlaFlagNested)
	if got := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, protocolData), nftaDataValue); fmt.Sprint(got) != "[17]" {
		t.Fatalf("bulk-demotion protocol comparison = %v, want UDP protocol 17", got)
	}
	classData := findNFTTestAttribute(t, data[4], nftaCmpData|nlaFlagNested)
	if got := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, classData), nftaDataValue); fmt.Sprint(got) != "[0 0 0 7]" {
		t.Fatalf("bulk-demotion class comparison = %v, want mark 7", got)
	}
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, data[5], nftaCTKey)); got != nftCTBytes {
		t.Fatalf("bulk-demotion conntrack key = %d, want NFT_CT_BYTES (%d)", got, nftCTBytes)
	}
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, data[6], nftaCmpOp)); got != nftCmpGreaterThan {
		t.Fatalf("bulk-demotion compare op = %d, want NFT_CMP_GT", got)
	}
	thresholdData := findNFTTestAttribute(t, data[6], nftaCmpData|nlaFlagNested)
	if got := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, thresholdData), nftaDataValue); fmt.Sprint(got) != "[0 0 0 0 18 192 0 0]" {
		t.Fatalf("bulk-demotion threshold = %v, want big-endian %d", got, threshold)
	}
	for _, index := range []int{8, 11} {
		maskData := findNFTTestAttribute(t, data[index], nftaBitwiseMask|nlaFlagNested)
		mask := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, maskData), nftaDataValue)
		if fmt.Sprint(mask) != "[255 255 255 0]" {
			t.Errorf("mark update %d mask = %v, want upper 24 bits", index, mask)
		}
		xorData := findNFTTestAttribute(t, data[index], nftaBitwiseXor|nlaFlagNested)
		xor := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, xorData), nftaDataValue)
		if fmt.Sprint(xor) != "[0 0 0 6]" {
			t.Errorf("mark update %d value = %v, want class 6", index, xor)
		}
	}
}

func TestBuildNFTBulkDemotionRejectsUnsupportedInputs(t *testing.T) {
	for _, tc := range []struct {
		protocol uint8
		class    uint8
	}{
		{protocol: 1, class: 4},
		{protocol: 6, class: 1},
		{protocol: 17, class: 0x11},
	} {
		if _, err := buildNFTBulkDemotionExpressions(tc.protocol, tc.class, 1); err == nil {
			t.Errorf("bulk-demotion builder accepted protocol=%d class=%#x", tc.protocol, tc.class)
		}
	}
}

func TestBuildNFTICMPClassifierExpressions(t *testing.T) {
	for _, tc := range []struct {
		protocol uint8
		family   byte
	}{{protocol: 1, family: nfprotoIPv4}, {protocol: 58, family: nfprotoIPv6}} {
		expressions, err := buildNFTICMPClassifierExpressions(tc.protocol)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := len(expressions), 11; got != want {
			t.Fatalf("ICMP protocol %d expression count = %d, want %d", tc.protocol, got, want)
		}
		familyAttrs := nftTestExpressionData(t, expressions[1])
		familyData := findNFTTestAttribute(t, familyAttrs, nftaCmpData|nlaFlagNested)
		if got := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, familyData), nftaDataValue); fmt.Sprint(got) != fmt.Sprintf("[%d]", tc.family) {
			t.Fatalf("ICMP family compare = %v, want %d", got, tc.family)
		}
		protocolAttrs := nftTestExpressionData(t, expressions[3])
		protocolData := findNFTTestAttribute(t, protocolAttrs, nftaCmpData|nlaFlagNested)
		if got := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, protocolData), nftaDataValue); fmt.Sprint(got) != fmt.Sprintf("[%d]", tc.protocol) {
			t.Fatalf("ICMP protocol compare = %v, want %d", got, tc.protocol)
		}
		if name := string(findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, expressions[10]), nftaExprName)); name != "immediate\x00" {
			t.Fatalf("ICMP final expression = %q, want immediate verdict", name)
		}
	}
	if _, err := buildNFTICMPClassifierExpressions(17); err == nil {
		t.Fatal("ICMP builder accepted UDP protocol")
	}
}

func TestNSSQoSNativeBulkDemotionMatchesTextPolicy(t *testing.T) {
	const threshold = uint64(987654321)
	policy, err := buildNSSQoSNFT(nssQoSRuleConfig{Interfaces: []string{"eth0"}, BulkBytes: threshold})
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("meta l4proto { tcp, udp } meta mark & 0xff == { 0x4, 0x7, 0x8 } ct bytes > %d %s %s",
		threshold, qosMetaMarkSet("0x6"), qosCtMarkSet("0x6"))
	if !containsLine(policy, want) {
		t.Fatalf("text policy missing bulk-demotion rule %q", want)
	}
	for _, protocol := range []uint8{6, 17} {
		for _, class := range []uint8{0x4, 0x7, 0x8} {
			if _, err := buildNFTBulkDemotionExpressions(protocol, class, threshold); err != nil {
				t.Errorf("native bulk rule protocol=%d class=%#x: %v", protocol, class, err)
			}
		}
	}
}

func TestNSSQoSNativeSpecialUDPSetPlanMatchesTextPolicy(t *testing.T) {
	cfg := nssQoSRuleConfig{Interfaces: []string{"eth0"}}
	policy, err := buildNSSQoSNFT(cfg)
	if err != nil {
		t.Fatal(err)
	}
	wantLines := []string{
		"udp dport { 53, 67, 68, 546, 547, 42, 5353, 5355 } " + qosSet("0x1"),
		"udp sport { 67, 68, 546, 547, 42, 5353, 5355 } " + qosSet("0x1"),
		"ip protocol icmp " + qosSet("0x1"),
		"meta l4proto ipv6-icmp " + qosSet("0x1"),
	}
	for _, line := range wantLines {
		if !containsLine(policy, line) {
			t.Errorf("text policy missing classifier rule %q", line)
		}
	}
	sets := nssQoSNativeSpecialUDPClassifierSets()
	if got, want := len(sets), 2; got != want {
		t.Fatalf("special UDP set count = %d, want %d", got, want)
	}
	if fmt.Sprint(sets[0].Ports) != "[53 67 68 546 547 42 5353 5355]" || sets[0].Offset != 2 {
		t.Errorf("special UDP destination set = %+v", sets[0])
	}
	if fmt.Sprint(sets[1].Ports) != "[67 68 546 547 42 5353 5355]" || sets[1].Offset != 0 {
		t.Errorf("special UDP source set = %+v", sets[1])
	}
}

func TestBuildNSSQoSNativeClassifyExtrasBatch(t *testing.T) {
	cfg := nssQoSRuleConfig{BulkBytes: 314572800}
	batch, ackSequences, err := buildNSSQoSNativeClassifyExtrasBatch(cfg)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		t.Fatalf("parse native classifier extras batch: %v", err)
	}
	// begin + 2 sets + 2 element lists + 6 bulk + 2 ICMP + 2 UDP rules + end
	if got, want := len(messages), 16; got != want {
		t.Fatalf("batch message count = %d, want %d", got, want)
	}
	if got, want := len(ackSequences), 14; got != want {
		t.Fatalf("ACK count = %d, want %d", got, want)
	}
	if messages[0].Header.Type != nfnetlinkBatchBegin || messages[len(messages)-1].Header.Type != nfnetlinkBatchEnd {
		t.Fatal("batch missing begin/end messages")
	}
	for index, wantSet := range nssQoSNativeSpecialUDPClassifierSets() {
		message := messages[index+1]
		if message.Header.Type != nfnetlinkSubsystemNFT<<8|nftMessageNewSet {
			t.Fatalf("message %d type = %#x, want NEWSET", index+1, message.Header.Type)
		}
		attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
		if got := string(findNFTTestAttribute(t, attrs, nftaSetName)); got != wantSet.Name+"\x00" {
			t.Errorf("special set name = %q, want %q", got, wantSet.Name)
		}
	}
	for index, wantSet := range nssQoSNativeSpecialUDPClassifierSets() {
		message := messages[index+3]
		if message.Header.Type != nfnetlinkSubsystemNFT<<8|nftMessageNewSetElem {
			t.Fatalf("message %d type = %#x, want NEWSETELEM", index+3, message.Header.Type)
		}
		attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
		if got := string(findNFTTestAttribute(t, attrs, nftaSetElemListSet)); got != wantSet.Name+"\x00" {
			t.Errorf("special set element target = %q, want %q", got, wantSet.Name)
		}
	}
	wantFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_APPEND)
	for i, message := range messages[5 : len(messages)-1] {
		if message.Header.Type != nfnetlinkSubsystemNFT<<8|nftMessageNewRule || message.Header.Flags != wantFlags {
			t.Fatalf("classifier rule %d header type/flags = %#x/%#x", i, message.Header.Type, message.Header.Flags)
		}
		attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
		if got := string(findNFTTestAttribute(t, attrs, nftaRuleChain)); got != "qos_classify\x00" {
			t.Errorf("classifier rule %d chain = %q", i, got)
		}
	}
	seen := make(map[uint32]bool, len(ackSequences))
	for _, seq := range ackSequences {
		if seq == 0 || seen[seq] {
			t.Errorf("invalid/duplicate ACK sequence %d", seq)
		}
		seen[seq] = true
	}
}
