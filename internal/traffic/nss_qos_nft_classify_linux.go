//go:build linux

package traffic

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

const (
	nftCTBytes        = 15 // NFT_CT_BYTES in linux/netfilter/nf_tables.h
	nftCmpGreaterThan = 4  // NFT_CMP_GT
)

// buildNFTBulkDemotionExpressions compiles one of the six TCP/UDP and
// original-class variants of the policy rule:
//
// meta l4proto { tcp, udp } meta mark & 0xff == { 0x4, 0x7, 0x8 }
// ct bytes > <threshold> meta/ct mark set (... | 0x6)
//
// The shared nft text rule is expanded into one rule per protocol and class.
// Both packet and conntrack mark updates preserve the upper 24 bits.
func buildNFTBulkDemotionExpressions(protocol, class uint8, threshold uint64) ([][]byte, error) {
	if protocol != 6 && protocol != 17 {
		return nil, fmt.Errorf("unsupported bulk-demotion L4 protocol %d", protocol)
	}
	if class != 0x4 && class != 0x7 && class != 0x8 {
		return nil, fmt.Errorf("unsupported bulk-demotion source class %#x", class)
	}

	classMask := []byte{0, 0, 0, 0xff}
	keepMask := []byte{0xff, 0xff, 0xff, 0}
	bulkClass := []byte{0, 0, 0, 0x6}
	classValue := []byte{0, 0, 0, class}
	thresholdValue := make([]byte, 8)
	binary.BigEndian.PutUint64(thresholdValue, threshold)

	expressions := [][]byte{
		nftExprMetaLoad(nftMetaL4Proto, nftReg1),
		nftExprCompareEqual(nftReg1, []byte{protocol}),
		nftExprMetaLoad(nftMetaMark, nftReg1),
		nftExprBitwiseMaskXOR(nftReg1, nftReg1, 4, classMask, []byte{0, 0, 0, 0}),
		nftExprCompareEqual(nftReg1, classValue),
		nftExprCTLoad(nftCTBytes, nftReg1),
		nftExprCompareGreaterThan(nftReg1, thresholdValue),
		nftExprMetaLoad(nftMetaMark, nftReg1),
		nftExprBitwiseMaskXOR(nftReg1, nftReg1, 4, keepMask, bulkClass),
		nftExprMetaStore(nftMetaMark, nftReg1),
		nftExprCTLoad(nftCTMark, nftReg1),
		nftExprBitwiseMaskXOR(nftReg1, nftReg1, 4, keepMask, bulkClass),
		nftExprCTStore(nftCTMark, nftReg1),
	}
	return expressions, nil
}

// buildNFTQoSClassMarkExpressions mirrors qosSet(): replace the low byte of
// both packet and conntrack marks, preserve the other bits, then jump to the
// DSCP chain. It is shared by ICMP and the special UDP classifier.
func buildNFTQoSClassMarkExpressions(class uint8) ([][]byte, error) {
	if class == 0 || class > 0x11 {
		return nil, fmt.Errorf("invalid QoS class mark %#x", class)
	}
	keepMask := []byte{0xff, 0xff, 0xff, 0}
	classValue := []byte{0, 0, 0, class}
	expressions := [][]byte{
		nftExprMetaLoad(nftMetaMark, nftReg1),
		nftExprBitwiseMaskXOR(nftReg1, nftReg1, 4, keepMask, classValue),
		nftExprMetaStore(nftMetaMark, nftReg1),
		nftExprCTLoad(nftCTMark, nftReg1),
		nftExprBitwiseMaskXOR(nftReg1, nftReg1, 4, keepMask, classValue),
		nftExprCTStore(nftCTMark, nftReg1),
		nftExprGotoChain("qos_dscp"),
	}
	return expressions, nil
}

func buildNFTICMPClassifierExpressions(protocol uint8) ([][]byte, error) {
	var family byte
	switch protocol {
	case 1:
		family = nfprotoIPv4
	case 58:
		family = nfprotoIPv6
	default:
		return nil, fmt.Errorf("unsupported ICMP L4 protocol %d", protocol)
	}
	expressions := [][]byte{
		nftExprMetaLoad(nftMetaNFProto, nftReg1),
		nftExprCompareEqual(nftReg1, []byte{family}),
		nftExprMetaLoad(nftMetaL4Proto, nftReg1),
		nftExprCompareEqual(nftReg1, []byte{protocol}),
	}
	markExpressions, err := buildNFTQoSClassMarkExpressions(0x1)
	if err != nil {
		return nil, err
	}
	return append(expressions, markExpressions...), nil
}

func nssQoSNativeSpecialUDPSetID(index uint32) uint32 {
	return uint32(len(nssQoSPortRuleGroups)*2) + index
}

func nssQoSNativeSpecialUDPClassifierSets() []nftPortClassifierSet {
	return []nftPortClassifierSet{
		{
			Name: "special_udp_dport", Protocol: 17,
			Ports:  []uint16{53, 67, 68, 546, 547, 42, 5353, 5355},
			Offset: 2, Class: 0x1, SetID: nssQoSNativeSpecialUDPSetID(1),
		},
		{
			Name: "special_udp_sport", Protocol: 17,
			Ports:  []uint16{67, 68, 546, 547, 42, 5353, 5355},
			Offset: 0, Class: 0x1, SetID: nssQoSNativeSpecialUDPSetID(2),
		},
	}
}

// buildNSSQoSNativeClassifyExtrasBatch serializes the next ordered classifier
// block after conntrack restore and the pre-existing 0x40 early return:
// bulk demotion, IPv4/IPv6 ICMP, and special UDP ports. It creates both UDP
// sets before referencing them. This remains a partial builder: callers must
// compose it with the table/chains, mark-return/fallback rules, ordinary port
// groups, DSCP rules and hook rules before any production activation.
func buildNSSQoSNativeClassifyExtrasBatch(cfg nssQoSRuleConfig) ([]byte, []uint32, error) {
	sets := nssQoSNativeSpecialUDPClassifierSets()
	beginSeq := nextNFTSequence()
	batchData := appendNFTGenHeader(nil, 0, nfnetlinkSubsystemNFT)
	batch := buildRawNetlinkMessage(nfnetlinkBatchBegin, syscall.NLM_F_REQUEST, beginSeq, batchData)
	ackSequences := make([]uint32, 0, len(sets)*2+6+2+len(sets))
	createFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_EXCL)
	elementFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE)
	ruleFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_APPEND)

	// Sets and elements must exist before the lookup rules are appended.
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
		batch = append(batch, buildRawNetlinkMessage((nfnetlinkSubsystemNFT<<8)|nftMessageNewSetElem, elementFlags, sequence, payload)...)
		ackSequences = append(ackSequences, sequence)
	}

	appendRule := func(chain string, expressions [][]byte) error {
		payload, err := buildNFTNewRulePayload("qos_custom", chain, expressions)
		if err != nil {
			return err
		}
		sequence := nextNFTSequence()
		batch = append(batch, buildRawNetlinkMessage((nfnetlinkSubsystemNFT<<8)|nftMessageNewRule, ruleFlags, sequence, payload)...)
		ackSequences = append(ackSequences, sequence)
		return nil
	}

	// The source policy demotes only selected original classes once the
	// conntrack byte counter exceeds the configured threshold.
	for _, protocol := range []uint8{6, 17} {
		for _, class := range []uint8{0x4, 0x7, 0x8} {
			expressions, err := buildNFTBulkDemotionExpressions(protocol, class, cfg.BulkBytes)
			if err != nil {
				return nil, nil, err
			}
			if err := appendRule("qos_classify", expressions); err != nil {
				return nil, nil, err
			}
		}
	}

	for _, protocol := range []uint8{1, 58} {
		expressions, err := buildNFTICMPClassifierExpressions(protocol)
		if err != nil {
			return nil, nil, err
		}
		if err := appendRule("qos_classify", expressions); err != nil {
			return nil, nil, err
		}
	}

	for _, set := range sets {
		expressions, err := buildNFTPortClassifierExpressions(set)
		if err != nil {
			return nil, nil, err
		}
		if err := appendRule("qos_classify", expressions); err != nil {
			return nil, nil, err
		}
	}

	endSeq := nextNFTSequence()
	batch = append(batch, buildRawNetlinkMessage(nfnetlinkBatchEnd, syscall.NLM_F_REQUEST, endSeq, batchData)...)
	return batch, ackSequences, nil
}

func nftExprCompareGreaterThan(source uint32, value []byte) []byte {
	attrs := appendNFTU32Attribute(nil, nftaCmpSReg, source)
	attrs = appendNFTU32Attribute(attrs, nftaCmpOp, nftCmpGreaterThan)
	data := appendNetlinkAttribute(nil, nftaDataValue, value)
	attrs = appendNetlinkAttribute(attrs, nftaCmpData|nlaFlagNested, data)
	return nftExpr("cmp", attrs)
}
