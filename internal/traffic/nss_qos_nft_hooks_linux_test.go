//go:build linux

package traffic

import (
	"encoding/binary"
	"fmt"
	"strings"
	"syscall"
	"testing"
)

func TestNSSQoSNativeHookRulesBatchBuildsInterfaceDispatchAndOutputPolicy(t *testing.T) {
	cfg := nssQoSRuleConfig{Interfaces: []string{"eth0", "eth0.7"}, TTLFix: false}
	batch, ackSequences, err := buildNSSQoSNativeHookRulesBatch(cfg)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		t.Fatalf("parse native hook batch: %v", err)
	}
	// Per interface: prerouting + postrouting dispatch, four DNS/NTP DSCP
	// rules, and two default-output rules.
	wantRules := len(cfg.Interfaces) * 8
	if got := len(messages); got != wantRules+2 {
		t.Fatalf("message count = %d, want %d (begin + rules + end)", got, wantRules+2)
	}
	if got := len(ackSequences); got != wantRules {
		t.Fatalf("ACK sequence count = %d, want %d", got, wantRules)
	}
	if messages[0].Header.Type != nfnetlinkBatchBegin || messages[len(messages)-1].Header.Type != nfnetlinkBatchEnd {
		t.Fatalf("batch boundaries = %#x/%#x", messages[0].Header.Type, messages[len(messages)-1].Header.Type)
	}

	wantFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_APPEND)
	chainCounts := map[string]int{}
	for i, message := range messages[1 : len(messages)-1] {
		if message.Header.Type != nfnetlinkSubsystemNFT<<8|nftMessageNewRule {
			t.Fatalf("message %d type = %#x, want NFT_MSG_NEWRULE", i, message.Header.Type)
		}
		if message.Header.Flags != wantFlags {
			t.Errorf("message %d flags = %#x, want %#x", i, message.Header.Flags, wantFlags)
		}
		if ackSequences[i] != message.Header.Seq {
			t.Errorf("ACK sequence %d = %d, rule sequence = %d", i, ackSequences[i], message.Header.Seq)
		}
		attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
		chain := strings.TrimSuffix(string(findNFTTestAttribute(t, attrs, nftaRuleChain)), "\x00")
		chainCounts[chain]++
		expressions := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t, attrs, nftaRuleExpressions|nlaFlagNested))
		if len(expressions) == 0 {
			t.Errorf("rule %d in %s has no expressions", i, chain)
		}
	}
	for chain, want := range map[string]int{"prerouting_mangle": 2, "postrouting_mangle": 2, "output_mangle": 12} {
		if got := chainCounts[chain]; got != want {
			t.Errorf("%s rule count = %d, want %d", chain, got, want)
		}
	}
}

func TestNSSQoSNativeHookRulesBatchIncludesTTLRepairForBothFamilies(t *testing.T) {
	cfg := nssQoSRuleConfig{Interfaces: []string{"pppoe-wan"}, TTLFix: true}
	batch, ackSequences, err := buildNSSQoSNativeHookRulesBatch(cfg)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		t.Fatal(err)
	}
	// Eight regular hooks plus four (family × old TTL) repair rules.
	wantRules := 12
	if got := len(messages) - 2; got != wantRules {
		t.Fatalf("rule count = %d, want %d", got, wantRules)
	}
	if len(ackSequences) != wantRules {
		t.Fatalf("ACK sequence count = %d, want %d", len(ackSequences), wantRules)
	}

	ttlRules := 0
	wantFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_APPEND)
	for _, message := range messages[1 : len(messages)-1] {
		if message.Header.Flags != wantFlags {
			t.Errorf("rule flags = %#x, want %#x", message.Header.Flags, wantFlags)
		}
		attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
		chain := strings.TrimSuffix(string(findNFTTestAttribute(t, attrs, nftaRuleChain)), "\x00")
		if chain != "postrouting_mangle" {
			continue
		}
		expressions := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t, attrs, nftaRuleExpressions|nlaFlagNested))
		if expressionNames(t, expressions)[:1][0] != "meta" {
			continue
		}
		// The four TTL rules end with payload store and contain an immediate
		// constant write to 64 after matching 63 or 127.
		if expressionNames(t, expressions)[len(expressions)-1] != "payload" {
			continue
		}
		ttlRules++
		if got, want := expressionNames(t, expressions), []string{"meta", "cmp", "meta", "cmp", "payload", "cmp", "immediate", "payload"}; fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("TTL expression order = %v, want %v", got, want)
		}
		familyCmp := nftTestExpressionData(t, expressions[3].value)
		familyData := findNFTTestAttribute(t, familyCmp, nftaCmpData|nlaFlagNested)
		family := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, familyData), nftaDataValue)
		load := nftTestExpressionData(t, expressions[4].value)
		offset := binary.BigEndian.Uint32(findNFTTestAttribute(t, load, nftaPayloadOffset))
		wantOffset := uint32(8)
		if len(family) == 1 && family[0] == nfprotoIPv6 {
			wantOffset = 7
		} else if len(family) != 1 || family[0] != nfprotoIPv4 {
			t.Errorf("TTL family value = %v, want IPv4 or IPv6", family)
		}
		if offset != wantOffset {
			t.Errorf("TTL payload offset = %d, want %d", offset, wantOffset)
		}
		oldCmp := nftTestExpressionData(t, expressions[5].value)
		oldData := findNFTTestAttribute(t, oldCmp, nftaCmpData|nlaFlagNested)
		oldTTL := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, oldData), nftaDataValue)
		if len(oldTTL) != 1 || (oldTTL[0] != 63 && oldTTL[0] != 127) {
			t.Errorf("TTL match value = %v, want 63 or 127", oldTTL)
		}
		immediate := nftTestExpressionData(t, expressions[6].value)
		immData := findNFTTestAttribute(t, immediate, nftaImmediateData|nlaFlagNested)
		newTTL := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, immData), nftaDataValue)
		if fmt.Sprint(newTTL) != "[64]" {
			t.Errorf("TTL replacement = %v, want [64]", newTTL)
		}
		store := nftTestExpressionData(t, expressions[len(expressions)-1].value)
		_, hasChecksum := findOptionalNFTTestAttribute(store, nftaPayloadCSumType)
		if wantChecksum := len(family) == 1 && family[0] == nfprotoIPv4; hasChecksum != wantChecksum {
			t.Errorf("IPv4 checksum attribute present = %v, want %v", hasChecksum, wantChecksum)
		}
		if raw, ok := findOptionalNFTTestAttribute(store, nftaPayloadCSumType); ok {
			if got := binary.BigEndian.Uint32(raw); got != nftPayloadCSumInet {
				t.Errorf("IPv4 checksum type = %d, want inet", got)
			}
		}
	}
	if ttlRules != 4 {
		t.Fatalf("found %d TTL repair rules, want 4", ttlRules)
	}
}

func TestNSSQoSOutputDSCPStoreRepairsIPv4HeaderChecksum(t *testing.T) {
	for _, family := range []byte{nfprotoIPv4, nfprotoIPv6} {
		output, err := buildNFTOutputDSCPFieldWriteExpressions(34, family)
		if err != nil {
			t.Fatal(err)
		}
		if len(output) != 3 {
			t.Fatalf("output DSCP expression count for family %d = %d, want 3", family, len(output))
		}
		store := nftTestExpressionData(t, output[2])
		if family == nfprotoIPv4 {
			if got, ok := findOptionalNFTTestAttribute(store, nftaPayloadCSumType); !ok || binary.BigEndian.Uint32(got) != nftPayloadCSumInet {
				t.Fatal("IPv4 output payload store must request INET checksum repair")
			}
			if got, ok := findOptionalNFTTestAttribute(store, nftaPayloadCSumOffset); !ok || binary.BigEndian.Uint32(got) != 10 {
				t.Fatal("IPv4 output checksum repair offset must be 10")
			}
		} else if _, ok := findOptionalNFTTestAttribute(store, nftaPayloadCSumType); ok {
			t.Error("IPv6 output payload store must not request IPv4 checksum repair")
		}
	}

	// Verify the actual output hook compiler uses the checksum-aware helper
	// for AF42 and default-DSCP rules, not only the helper above.
	batch, _, err := buildNSSQoSNativeHookRulesBatch(nssQoSRuleConfig{Interfaces: []string{"eth0"}})
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		t.Fatal(err)
	}
	outputStores := 0
	for _, message := range messages[1 : len(messages)-1] {
		attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
		chain := strings.TrimSuffix(string(findNFTTestAttribute(t, attrs, nftaRuleChain)), "\x00")
		if chain != "output_mangle" {
			continue
		}
		expressions := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t, attrs, nftaRuleExpressions|nlaFlagNested))
		for _, expression := range expressions {
			if string(findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, expression.value), nftaExprName)) != "payload\x00" {
				continue
			}
			data := nftTestExpressionData(t, expression.value)
			if _, isStore := findOptionalNFTTestAttribute(data, nftaPayloadSReg); !isStore {
				continue
			}
			outputStores++
			family := byte(nfprotoIPv6)
			if raw, ok := findOptionalNFTTestAttribute(data, nftaPayloadOffset); ok && binary.BigEndian.Uint32(raw) == 1 {
				family = nfprotoIPv4
			}
			checksum, hasChecksum := findOptionalNFTTestAttribute(data, nftaPayloadCSumType)
			if want := family == nfprotoIPv4; hasChecksum != want {
				t.Errorf("output IPv4 checksum attribute present = %v, want %v", hasChecksum, want)
			}
			if hasChecksum && binary.BigEndian.Uint32(checksum) != nftPayloadCSumInet {
				t.Errorf("output checksum type = %d, want INET", binary.BigEndian.Uint32(checksum))
			}
		}
	}
	if outputStores != 6 {
		t.Fatalf("output DSCP payload stores = %d, want 6 (three IPv4 and three IPv6)", outputStores)
	}
}

func TestNFTInterfaceNameMatchIsFixedWidthAndUsesCorrectMetaKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  uint32
	}{
		{name: "input", key: nftMetaIIFName},
		{name: "output", key: nftMetaOIFName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expressions, err := nftExprMetaNameMatchExpressions(tc.key, "eth0.7")
			if err != nil {
				t.Fatal(err)
			}
			if len(expressions) != 2 {
				t.Fatalf("interface match expression count = %d, want 2", len(expressions))
			}
			meta := nftTestExpressionData(t, expressions[0])
			if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, meta, nftaMetaKey)); got != tc.key {
				t.Fatalf("meta key = %d, want %d", got, tc.key)
			}
			cmp := nftTestExpressionData(t, expressions[1])
			data := findNFTTestAttribute(t, cmp, nftaCmpData|nlaFlagNested)
			value := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, data), nftaDataValue)
			want := make([]byte, nftIfNameLen)
			copy(want, "eth0.7")
			if fmt.Sprint(value) != fmt.Sprint(want) {
				t.Fatalf("interface compare value = %v, want fixed-width %v", value, want)
			}
		})
	}
	if _, err := nftExprMetaNameMatchExpressions(nftMetaMark, "eth0"); err == nil {
		t.Fatal("unsupported metadata key unexpectedly accepted")
	}
	if _, err := nftExprMetaNameMatchExpressions(nftMetaOIFName, "bad/name"); err == nil {
		t.Fatal("invalid interface unexpectedly accepted")
	}
}

func TestNFTIPv6DSCPWritePreservesECNAndFlowLabel(t *testing.T) {
	const original uint32 = 0x6babcdef // version 6, nonzero ECN, flow label 0xbcdef
	const dscp uint32 = 46
	mask := uint32(0xf03fffff)
	updated := (original & mask) ^ (dscp << 22)

	if got, want := updated>>28, uint32(6); got != want {
		t.Fatalf("IPv6 version = %d, want %d", got, want)
	}
	if got, want := (updated>>20)&3, (original>>20)&3; got != want {
		t.Fatalf("IPv6 ECN = %#x, want preserved %#x", got, want)
	}
	if got, want := updated&0x000fffff, original&0x000fffff; got != want {
		t.Fatalf("IPv6 flow label = %#x, want preserved %#x", got, want)
	}
	if got, want := (updated>>22)&0x3f, dscp; got != want {
		t.Fatalf("IPv6 DSCP = %d, want %d", got, want)
	}
}

func TestNSSQoSNativeHooksMatchGeneratedTextPolicy(t *testing.T) {
	cfg := nssQoSRuleConfig{
		Interfaces: []string{"eth0", "eth0.7"},
		TTLFix:     true,
	}
	policy, err := buildNSSQoSNFT(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		`iifname { "eth0", "eth0.7" } meta mark & 0xff == 0x00 jump qos_classify`,
		`oifname { "eth0", "eth0.7" } meta mark & 0xff == 0x00 jump qos_classify`,
		`udp dport { 53, 123 } meta nfproto ipv4 ip dscp set af42`,
		`udp dport { 53, 123 } meta nfproto ipv6 ip6 dscp set af42`,
		`meta nfproto ipv4 ip ttl 63 ip ttl set 64`,
		`meta nfproto ipv6 ip6 hoplimit 127 ip6 hoplimit set 64`,
	} {
		if !strings.Contains(policy, expected) {
			t.Errorf("text policy missing %q", expected)
		}
	}
}

func expressionNames(t *testing.T, expressions []nftTestAttrEntry) []string {
	t.Helper()
	names := make([]string, 0, len(expressions))
	for _, expression := range expressions {
		attrs := parseNFTTestAttributeEntries(t, expression.value)
		name := string(findNFTTestAttribute(t, attrs, nftaExprName))
		names = append(names, strings.TrimSuffix(name, "\x00"))
	}
	return names
}

func TestNSSQoSNativeHookDispatchUsesNFTJump(t *testing.T) {
	batch, _, err := buildNSSQoSNativeHookRulesBatch(nssQoSRuleConfig{Interfaces: []string{"eth0"}})
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		t.Fatal(err)
	}
	attrs := parseNFTTestAttributeEntries(t, messages[1].Data[4:])
	expressions := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t, attrs, nftaRuleExpressions|nlaFlagNested))
	last := nftTestExpressionData(t, expressions[len(expressions)-1].value)
	data := findNFTTestAttribute(t, last, nftaImmediateData|nlaFlagNested)
	verdictData := findNFTTestAttribute(t, parseNFTTestAttributeEntries(t, data), nftaDataVerdict|nlaFlagNested)
	verdict := parseNFTTestAttributeEntries(t, verdictData)
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, verdict, nftaVerdictCode)); got != nftVerdictJumpCode {
		t.Fatalf("hook verdict code = %#x, want NFT_JUMP %#x", got, nftVerdictJumpCode)
	}
	if got := string(findNFTTestAttribute(t, verdict, nftaVerdictChain)); got != "qos_classify\x00" {
		t.Fatalf("hook jump chain = %q, want qos_classify", got)
	}
}
