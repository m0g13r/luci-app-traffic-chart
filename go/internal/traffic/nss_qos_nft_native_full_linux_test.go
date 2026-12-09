//go:build linux

package traffic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
)

func TestSubmitNFTBatchWaitsForACKOnlyAfterSuccessfulSend(t *testing.T) {
	payload := []byte{1, 2, 3}
	sequences := []uint32{7, 8}
	var events []string
	err := submitNFTBatch(payload, sequences,
		func(got []byte) error {
			events = append(events, "send")
			if string(got) != string(payload) {
				t.Fatalf("sent payload = %v, want %v", got, payload)
			}
			return nil
		},
		func(got []uint32) error {
			events = append(events, "ack")
			if fmt.Sprint(got) != fmt.Sprint(sequences) {
				t.Fatalf("ACK sequences = %v, want %v", got, sequences)
			}
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := fmt.Sprint(events), "[send ack]"; got != want {
		t.Fatalf("transport order = %s, want %s", got, want)
	}
}

func TestSubmitNFTBatchDoesNotWaitAfterSendFailure(t *testing.T) {
	sendErr := syscall.EPERM
	waitCalled := false
	err := submitNFTBatch([]byte{1}, []uint32{1},
		func([]byte) error { return sendErr },
		func([]uint32) error { waitCalled = true; return nil },
	)
	if !errors.Is(err, sendErr) {
		t.Fatalf("submit error = %v, want wrapped %v", err, sendErr)
	}
	if waitCalled {
		t.Fatal("ACK wait called after netlink send failed")
	}
}

func TestSubmitNFTBatchRequiresACKListAndTransport(t *testing.T) {
	sendCalled := false
	send := func([]byte) error { sendCalled = true; return nil }
	wait := func([]uint32) error { return nil }
	if err := submitNFTBatch([]byte{1}, nil, send, wait); err == nil {
		t.Fatal("accepted batch without ACK sequences")
	}
	if sendCalled {
		t.Fatal("sent batch without ACK sequences")
	}
	if err := submitNFTBatch([]byte{1}, []uint32{1}, nil, wait); err == nil {
		t.Fatal("accepted incomplete transport")
	}
	if err := submitNFTBatch([]byte{1}, []uint32{1}, send, nil); err == nil {
		t.Fatal("accepted incomplete transport")
	}
}

func TestNSSQoSNativeFullBatchIsOneAtomicACKedTransaction(t *testing.T) {
	cfg := nssQoSRuleConfig{
		Interfaces:      []string{"eth0", "eth1.20"},
		PPPoEMSSDevice:  "pppoe-wan",
		BulkBytes:       314572800,
		FTPHelper:       true,
		DNSRedirect:     true,
		DNSRedirectExcl: []string{"wg0", "tun0"},
		TTLFix:          true,
	}
	batch, ackSequences, err := buildNSSQoSNativeFullBatch(cfg)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		t.Fatalf("parse full native batch: %v", err)
	}
	if len(messages) < 4 || messages[0].Header.Type != nfnetlinkBatchBegin || messages[len(messages)-1].Header.Type != nfnetlinkBatchEnd {
		t.Fatalf("full batch does not have exactly one outer begin/end boundary")
	}
	for _, message := range messages[1 : len(messages)-1] {
		if message.Header.Type == nfnetlinkBatchBegin || message.Header.Type == nfnetlinkBatchEnd {
			t.Fatalf("nested batch control message %#x remains in composed transaction", message.Header.Type)
		}
		if message.Header.Flags&syscall.NLM_F_ACK == 0 {
			t.Fatalf("mutation type %#x sequence %d does not request ACK", message.Header.Type, message.Header.Seq)
		}
	}
	if got, want := len(ackSequences), len(messages)-2; got != want {
		t.Fatalf("ACK count = %d, want %d mutation messages", got, want)
	}
	for index, sequence := range ackSequences {
		if sequence != messages[index+1].Header.Seq {
			t.Errorf("ACK sequence[%d] = %d, operation sequence = %d", index, sequence, messages[index+1].Header.Seq)
		}
	}

	var tableCount, chainCount, setCount, setElemCount, objectCount, ruleCount int
	setIDsByName := make(map[string]uint32)
	setNamesByID := make(map[uint32]string)
	chainRules := make(map[string]int)
	ruleExpressions := make(map[string][][]string)
	dnsRedirectRules, mssClampRules, ftpHelperRules := 0, 0, 0
	for _, message := range messages[1 : len(messages)-1] {
		switch message.Header.Type {
		case nfnetlinkSubsystemNFT<<8 | nftMessageNewTable:
			tableCount++
		case nfnetlinkSubsystemNFT<<8 | nftMessageNewChain:
			chainCount++
		case nfnetlinkSubsystemNFT<<8 | nftMessageNewSet:
			setCount++
			attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
			name := strings.TrimRight(string(findNFTTestAttribute(t, attrs, nftaSetName)), "\x00")
			id := binary.BigEndian.Uint32(findNFTTestAttribute(t, attrs, nftaSetID))
			if id == 0 {
				t.Errorf("set %q has zero transaction ID", name)
			}
			if previous, exists := setNamesByID[id]; exists {
				t.Errorf("sets %q and %q share transaction ID %d", previous, name, id)
			}
			setIDsByName[name] = id
			setNamesByID[id] = name
		case nfnetlinkSubsystemNFT<<8 | nftMessageNewSetElem:
			setElemCount++
			attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
			name := strings.TrimRight(string(findNFTTestAttribute(t, attrs, nftaSetElemListSet)), "\x00")
			id := binary.BigEndian.Uint32(findNFTTestAttribute(t, attrs, nftaSetElemListSetID))
			if want := setIDsByName[name]; want == 0 || id != want {
				t.Errorf("set elements for %q use transaction ID %d, want %d", name, id, want)
			}
		case nfnetlinkSubsystemNFT<<8 | nftMessageNewObject:
			objectCount++
			attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
			if got := string(findNFTTestAttribute(t, attrs, nftaObjectName)); got != "ftp_helper\x00" {
				t.Errorf("conntrack helper object name = %q, want ftp_helper", got)
			}
			if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, attrs, nftaObjectType)); got != nftObjectCTHelper {
				t.Errorf("conntrack helper object type = %d, want %d", got, nftObjectCTHelper)
			}
			helperData := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t, attrs, nftaObjectData|nlaFlagNested))
			if got := string(findNFTTestAttribute(t, helperData, nftaCTHelperName)); got != "ftp\x00" {
				t.Errorf("conntrack helper type name = %q, want ftp", got)
			}
			l4 := findNFTTestAttribute(t, helperData, nftaCTHelperL4Proto)
			if len(l4) != 1 || l4[0] != nftL4ProtoTCP {
				t.Errorf("conntrack helper L4 protocol = %v, want one-byte TCP protocol %d", l4, nftL4ProtoTCP)
			}
			for _, attribute := range helperData {
				if attribute.kind == nftaCTHelperL3Proto {
					t.Errorf("inet conntrack helper unexpectedly pins L3 protocol to %v", attribute.value)
				}
			}
		case nfnetlinkSubsystemNFT<<8 | nftMessageNewRule:
			ruleCount++
			attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
			chain := string(findNFTTestAttribute(t, attrs, nftaRuleChain))
			chain = chain[:len(chain)-1]
			exprs := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t, attrs, nftaRuleExpressions|nlaFlagNested))
			for _, expression := range exprs {
				expressionAttrs := parseNFTTestAttributeEntries(t, expression.value)
				if string(findNFTTestAttribute(t, expressionAttrs, nftaExprName)) != "lookup\x00" {
					continue
				}
				lookupAttrs := parseNFTTestAttributeEntries(t, findNFTTestAttribute(t, expressionAttrs, nftaExprData|nlaFlagNested))
				setName := strings.TrimRight(string(findNFTTestAttribute(t, lookupAttrs, nftaLookupSet)), "\x00")
				setID := binary.BigEndian.Uint32(findNFTTestAttribute(t, lookupAttrs, nftaLookupSetID))
				if want := setIDsByName[setName]; want == 0 || setID != want {
					t.Errorf("lookup for set %q uses transaction ID %d, want %d", setName, setID, want)
				}
			}
			names := expressionNames(t, exprs)
			chainRules[chain]++
			ruleExpressions[chain] = append(ruleExpressions[chain], names)
			switch chain {
			case "prerouting_nat":
				dnsRedirectRules++
				if !containsString(names, "fib") || !containsString(names, "redir") || !containsString(names, "lookup") {
					t.Errorf("DNS redirect rule expressions = %v, want lookup/fib/redir", names)
				}
			case "forward_mangle":
				mssClampRules++
				if !containsString(names, "rt") || !containsString(names, "exthdr") || !containsString(names, "payload") {
					t.Errorf("PPPoE MSS clamp expressions = %v, want payload/rt/exthdr", names)
				}
			case "qos_classify":
				if containsString(names, "objref") {
					ftpHelperRules++
				}
			}
		default:
			t.Fatalf("unexpected native nft message type %#x", message.Header.Type)
		}
	}

	if tableCount != 1 {
		t.Errorf("table create count = %d, want 1", tableCount)
	}
	if want := len(nssQoSNFTChainPlan(cfg)); chainCount != want {
		t.Errorf("chain create count = %d, want %d", chainCount, want)
	}
	if setCount != len(nssQoSNativePortClassifierSetsMust(t))+len(nssQoSNativeSpecialUDPClassifierSets())+1 {
		t.Errorf("set create count = %d, want port + special UDP + DNS interface sets", setCount)
	}
	if setElemCount != setCount {
		t.Errorf("set element batch count = %d, want %d", setElemCount, setCount)
	}
	if objectCount != 1 {
		t.Errorf("stateful object count = %d, want one FTP helper", objectCount)
	}
	if dnsRedirectRules != 2 {
		t.Errorf("DNS redirect rule count = %d, want TCP and UDP", dnsRedirectRules)
	}
	if mssClampRules != 1 {
		t.Errorf("PPPoE MSS clamp rule count = %d, want one", mssClampRules)
	}
	if ftpHelperRules != 2 {
		t.Errorf("FTP helper classifier/assignment rule count = %d, want two assignment rules", ftpHelperRules)
	}
	for chain, want := range map[string]int{
		"qos_classify":       99,
		"qos_dscp":           34,
		"prerouting_mangle":  2,
		"postrouting_mangle": 10,
		"output_mangle":      12,
		"forward_mangle":     1,
		"prerouting_nat":     2,
	} {
		if got := chainRules[chain]; got != want {
			t.Errorf("chain %s rule count = %d, want %d", chain, got, want)
		}
	}
	if ruleCount != len(messages)-2-tableCount-chainCount-setCount-setElemCount-objectCount {
		t.Errorf("rule count accounting mismatch: %d", ruleCount)
	}
}

func TestNSSQoSNativeFullBatchReplaceIsAtomic(t *testing.T) {
	cfg := nssQoSRuleConfig{Interfaces: []string{"eth0"}, ReplaceExisting: true}
	batch, ackSequences, err := buildNSSQoSNativeFullBatch(cfg)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		t.Fatal(err)
	}
	if len(messages) < 4 || messages[0].Header.Type != nfnetlinkBatchBegin || messages[len(messages)-1].Header.Type != nfnetlinkBatchEnd {
		t.Fatalf("replacement batch is missing outer transaction boundary")
	}
	first, second := messages[1], messages[2]
	if first.Header.Type != nfnetlinkSubsystemNFT<<8|nftMessageDelTable {
		t.Fatalf("first replacement operation type = %#x, want NFT_MSG_DELTABLE", first.Header.Type)
	}
	if second.Header.Type != nfnetlinkSubsystemNFT<<8|nftMessageNewTable {
		t.Fatalf("second replacement operation type = %#x, want NFT_MSG_NEWTABLE", second.Header.Type)
	}
	for _, message := range []syscall.NetlinkMessage{first, second} {
		if message.Header.Flags&syscall.NLM_F_ACK == 0 {
			t.Errorf("replacement operation %#x does not request ACK", message.Header.Type)
		}
		attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
		if got := string(findNFTTestAttribute(t, attrs, nftaTableName)); got != "qos_custom\x00" {
			t.Errorf("replacement table name = %q, want qos_custom", got)
		}
	}
	if len(ackSequences) == 0 || ackSequences[0] != first.Header.Seq {
		t.Fatalf("first ACK sequence = %v, first operation sequence = %d", ackSequences, first.Header.Seq)
	}
}

func TestNSSQoSNativeFullBatchOmitsDisabledOptionalFeatures(t *testing.T) {
	cfg := nssQoSRuleConfig{Interfaces: []string{"eth0"}, BulkBytes: 0}
	batch, _, err := buildNSSQoSNativeFullBatch(cfg)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		t.Fatal(err)
	}
	for _, message := range messages {
		switch message.Header.Type {
		case nfnetlinkSubsystemNFT<<8 | nftMessageNewObject:
			t.Fatal("FTP helper object created while FTP helper is disabled")
		case nfnetlinkSubsystemNFT<<8 | nftMessageNewChain:
			attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
			name := string(findNFTTestAttribute(t, attrs, nftaChainName))
			if name == "prerouting_nat\x00" || name == "forward_mangle\x00" {
				t.Fatalf("optional chain %q created while feature is disabled", name)
			}
		case nfnetlinkSubsystemNFT<<8 | nftMessageNewSet:
			attrs := parseNFTTestAttributeEntries(t, message.Data[4:])
			if name := string(findNFTTestAttribute(t, attrs, nftaSetName)); name == "dns_ifnames\x00" {
				t.Fatal("DNS interface set created while DNS redirect is disabled")
			}
		}
	}
}

func TestNSSQoSNativeDNSRedirectExpressions(t *testing.T) {
	for _, protocol := range []uint8{nftL4ProtoUDP, nftL4ProtoTCP} {
		expressions, err := buildNFTDNSRedirectExpressions(protocol, 53)
		if err != nil {
			t.Fatal(err)
		}
		names := make([]string, 0, len(expressions))
		for _, expr := range expressions {
			parsed := parseNFTTestAttributeEntries(t, expr)
			names = append(names, string(findNFTTestAttribute(t, parsed, nftaExprName)))
		}
		want := []string{"meta\x00", "lookup\x00", "fib\x00", "cmp\x00", "meta\x00", "cmp\x00", "payload\x00", "cmp\x00", "immediate\x00", "redir\x00"}
		if fmt.Sprint(names) != fmt.Sprint(want) {
			t.Errorf("DNS protocol %d expression order = %v, want %v", protocol, names, want)
		}
		lookup := nftTestExpressionData(t, expressions[1])
		flags := findNFTTestAttribute(t, lookup, nftaLookupFlags)
		if got := binary.BigEndian.Uint32(flags); got != nftLookupInvert {
			t.Errorf("DNS interface lookup flags = %#x, want inverse lookup", got)
		}
		if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, lookup, nftaLookupSetID)); got != 53 {
			t.Errorf("DNS interface set ID = %d, want 53", got)
		}
		fib := nftTestExpressionData(t, expressions[2])
		if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, fib, nftFibFlags)); got != nftFibDaddr {
			t.Errorf("FIB flags = %#x, want DADDR", got)
		}
		if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, fib, nftFibResult)); got != nftFibAddrtype {
			t.Errorf("FIB result selector = %d, want NFT_FIB_RESULT_ADDRTYPE (%d)", got, nftFibAddrtype)
		}
		redirect := nftTestExpressionData(t, expressions[len(expressions)-1])
		if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, redirect, nftaRedirRegProtoMin)); got != nftReg1 {
			t.Errorf("redirect port register = %d, want NFT_REG_1", got)
		}
	}
}

func TestNSSQoSNativePPPoEMSSExpressions(t *testing.T) {
	expressions, err := buildNFTPPPoEMSSClampExpressions("pppoe-wan")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(expressions))
	for _, expr := range expressions {
		attrs := parseNFTTestAttributeEntries(t, expr)
		names = append(names, string(findNFTTestAttribute(t, attrs, nftaExprName)))
	}
	want := []string{"meta\x00", "cmp\x00", "meta\x00", "cmp\x00", "payload\x00", "bitwise\x00", "cmp\x00", "rt\x00", "exthdr\x00"}
	if fmt.Sprint(names) != fmt.Sprint(want) {
		t.Fatalf("PPPoE MSS expression order = %v, want %v", names, want)
	}
	exthdr := nftTestExpressionData(t, expressions[len(expressions)-1])
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, exthdr, nftaExthdrOffset)); got != 2 {
		t.Errorf("TCP MSS option data offset = %d, want 2", got)
	}
	if got := binary.BigEndian.Uint32(findNFTTestAttribute(t, exthdr, nftaExthdrLen)); got != 2 {
		t.Errorf("TCP MSS option data length = %d, want 2", got)
	}
}

func TestNSSQoSNativeFullBatchRejectsInvalidConfig(t *testing.T) {
	cases := []nssQoSRuleConfig{
		{},
		{Interfaces: []string{"bad interface"}},
		{Interfaces: []string{"eth0"}, PPPoEMSSDevice: "bad interface"},
		{Interfaces: []string{"eth0"}, DNSRedirectExcl: []string{"invalid/name"}},
	}
	for index, cfg := range cases {
		if _, _, err := buildNSSQoSNativeFullBatch(cfg); err == nil {
			t.Errorf("case %d accepted invalid config %+v", index, cfg)
		}
	}
}

func nssQoSNativePortClassifierSetsMust(t *testing.T) []nftPortClassifierSet {
	t.Helper()
	sets, err := nssQoSNativePortClassifierSets()
	if err != nil {
		t.Fatal(err)
	}
	return sets
}

func containsString(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}
