//go:build linux

package traffic

import (
	"context"
	"fmt"
	"os"
	"strings"
	"syscall"
)

const (
	nftMessageNewObject = 18 // NFT_MSG_NEWOBJ

	nftaLookupFlags = 5
	nftLookupInvert = 1

	nftFibDReg     = 1
	nftFibResult   = 2
	nftFibFlags    = 3
	nftFibAddrtype = 3
	nftFibDaddr    = 1 << 1
	nftRTTCPMSS    = 3

	nftaExthdrType   = 2
	nftaExthdrOffset = 3
	nftaExthdrLen    = 4
	nftaExthdrOp     = 6
	nftaExthdrSReg   = 7
	nftExthdrTCPOpt  = 1
	nftTCPOptionMSS  = 2

	nftaRTDReg = 1
	nftaRTKey  = 2

	nftaRedirRegProtoMin = 1

	nftaObjectTable   = 1
	nftaObjectName    = 2
	nftaObjectType    = 3
	nftaObjectData    = 4
	nftObjectCTHelper = 3

	nftaCTHelperName    = 1
	nftaCTHelperL3Proto = 2
	nftaCTHelperL4Proto = 3
	nftCTHelper         = 6

	nftL4ProtoTCP = 6
	nftL4ProtoUDP = 17
	nftRTNLocal   = 2

	nftVerdictReturn = -5
)

// RunNSSQoSNativeApply is the direct diagnostic/helper entry point for the
// native nftables transaction. The production SQM lifecycle calls the same
// native batch builder directly through applyNSSQoSPolicy.
func RunNSSQoSNativeApply(args []string) error {
	if len(args) != 3 {
		return fmt.Errorf("usage: trafficchartd sqm-nss-native-apply <iface> <iface-raw> <replace-existing:0|1>")
	}
	iface, ifaceRaw, replaceRaw := args[0], args[1], args[2]
	replaceRequested, err := parseNSSQoSBoolArg(replaceRaw)
	if err != nil {
		return fmt.Errorf("replace-existing: %w", err)
	}

	options := loadGlobalUCI(env("TC_CONF", "/etc/config/trafficchart"))
	pppoeMSS := resolveNSSPPPoEDevice(context.Background(), iface, ifaceRaw)
	cfg, warnings, err := nssQoSConfigFromOptions(iface, ifaceRaw, pppoeMSS, options, nssFTPHelperLoaded(), false)
	for _, warning := range warnings {
		fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-native-apply: warning: %s\n", warning)
	}
	if err != nil {
		return err
	}

	// The shell ABI adapter performs the same existence check before choosing
	// replacement mode. Recheck here to make the helper safe when invoked
	// directly, and avoid DELTABLE on a first installation.
	if replaceRequested {
		exists, err := nftTableExists(nfprotoInet, "qos_custom")
		if err != nil {
			return fmt.Errorf("check existing nftables table before replacement: %w", err)
		}
		cfg.ReplaceExisting = exists
	}

	ensureNSSConntrackAccounting()
	if err := applyNSSQoSNativeFullBatch(cfg); err != nil {
		return fmt.Errorf("apply native NSS QoS policy: %w", err)
	}
	return nil
}

// ensureNSSConntrackAccounting mirrors the legacy policy's best-effort sysctl
// enablement, required by the ct bytes bulk-demotion expression. Older kernels
// may not expose the sysctl; in that case the rest of the policy can still run.
func ensureNSSConntrackAccounting() {
	const path = "/proc/sys/net/netfilter/nf_conntrack_acct"
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		if !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-native-apply: warning: enable conntrack accounting: %v\n", err)
		}
		return
	}
	defer file.Close()
	if _, err := file.WriteString("1\n"); err != nil {
		fmt.Fprintf(os.Stderr, "trafficchartd sqm-nss-native-apply: warning: write conntrack accounting: %v\n", err)
	}
}

// buildNSSQoSNativeFullBatch composes the complete NSS QoS policy into one
// nftables transaction. The production SQM path applies this batch directly;
// text generation is retained only for diagnostics and reference tests.
func buildNSSQoSNativeFullBatch(cfg nssQoSRuleConfig) ([]byte, []uint32, error) {
	if err := validateNSSQoSNativeConfig(cfg); err != nil {
		return nil, nil, err
	}

	objectBatch, objectACKs, err := buildNSSQoSNativeNFTObjectBatch(cfg)
	if err != nil {
		return nil, nil, err
	}
	operations, ackSequences, err := appendNFTBatchOperations(nil, nil, objectBatch, objectACKs)
	if err != nil {
		return nil, nil, fmt.Errorf("append nftables table and chain objects: %w", err)
	}

	portSets, err := nssQoSNativePortClassifierSets()
	if err != nil {
		return nil, nil, err
	}
	specialSets := nssQoSNativeSpecialUDPClassifierSets()

	appendMutation := func(messageType uint16, flags uint16, payload []byte) error {
		sequence := nextNFTSequence()
		operations = append(operations, buildRawNetlinkMessage(messageType, flags, sequence, payload)...)
		if flags&syscall.NLM_F_ACK != 0 {
			ackSequences = append(ackSequences, sequence)
		}
		return nil
	}
	createSetFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_EXCL)
	setElemFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE)
	ruleFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_APPEND)

	// Create all lookup sets and their elements before any rule references them.
	allSets := append(append([]nftPortClassifierSet(nil), portSets...), specialSets...)
	for index := range allSets {
		allSets[index].SetID = uint32(index + 1)
	}
	portSets = allSets[:len(portSets)]
	specialSets = allSets[len(portSets):]
	for _, set := range allSets {
		payload, err := buildNFTNewSetPayload("qos_custom", set.Name, set.SetID)
		if err != nil {
			return nil, nil, err
		}
		if err := appendMutation((nfnetlinkSubsystemNFT<<8)|nftMessageNewSet, createSetFlags, payload); err != nil {
			return nil, nil, err
		}
	}
	for _, set := range allSets {
		payload, err := buildNFTNewSetElemPayload("qos_custom", set.Name, set.Ports, set.SetID)
		if err != nil {
			return nil, nil, err
		}
		if err := appendMutation((nfnetlinkSubsystemNFT<<8)|nftMessageNewSetElem, setElemFlags, payload); err != nil {
			return nil, nil, err
		}
	}

	if cfg.DNSRedirect {
		dnsIfaces := append([]string(nil), cfg.Interfaces...)
		for _, iface := range cfg.DNSRedirectExcl {
			dnsIfaces = appendUniqueString(dnsIfaces, iface)
		}
		dnsSetID := uint32(len(allSets) + 1)
		payload, err := buildNFTNewStringSetPayload("qos_custom", "dns_ifnames", nftIfNameLen, dnsSetID)
		if err != nil {
			return nil, nil, err
		}
		if err := appendMutation((nfnetlinkSubsystemNFT<<8)|nftMessageNewSet, createSetFlags, payload); err != nil {
			return nil, nil, err
		}
		payload, err = buildNFTNewStringSetElemPayload("qos_custom", "dns_ifnames", dnsIfaces, nftIfNameLen, dnsSetID)
		if err != nil {
			return nil, nil, err
		}
		if err := appendMutation((nfnetlinkSubsystemNFT<<8)|nftMessageNewSetElem, setElemFlags, payload); err != nil {
			return nil, nil, err
		}
	}

	if cfg.FTPHelper {
		payload, err := buildNFTConntrackFTPHelperObjectPayload("qos_custom", "ftp_helper")
		if err != nil {
			return nil, nil, err
		}
		if err := appendMutation((nfnetlinkSubsystemNFT<<8)|nftMessageNewObject, createSetFlags, payload); err != nil {
			return nil, nil, err
		}
	}

	appendRule := func(chain string, expressions [][]byte) error {
		payload, err := buildNFTNewRulePayload("qos_custom", chain, expressions)
		if err != nil {
			return err
		}
		return appendMutation((nfnetlinkSubsystemNFT<<8)|nftMessageNewRule, ruleFlags, payload)
	}

	// qos_classify order mirrors the text policy exactly: restore, preserve
	// reserved local-output marks, demote bulk, honour existing class marks,
	// then classify ICMP, special UDP, ordinary ports and finally BE fallback.
	for _, class := range nssQoSClasses {
		var mark uint64
		if _, err := fmt.Sscanf(class.Mark, "%x", &mark); err != nil {
			return nil, nil, fmt.Errorf("invalid QoS class mark %q: %w", class.Mark, err)
		}
		expressions, err := buildNFTConntrackMarkRestoreExpressions(uint8(mark))
		if err != nil {
			return nil, nil, err
		}
		if err := appendRule("qos_classify", expressions); err != nil {
			return nil, nil, err
		}
	}

	if err := appendRule("qos_classify", append(nftExprMarkLowByteIs(0x40), nftExprVerdict(nftVerdictReturn))); err != nil {
		return nil, nil, err
	}

	for _, protocol := range []uint8{nftL4ProtoTCP, nftL4ProtoUDP} {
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

	for _, class := range nssQoSClasses {
		var mark uint64
		if _, err := fmt.Sscanf(class.Mark, "%x", &mark); err != nil {
			return nil, nil, err
		}
		expressions := append(nftExprMarkLowByteIs(byte(mark)), nftExprGotoChain("qos_dscp"))
		if err := appendRule("qos_classify", expressions); err != nil {
			return nil, nil, err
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

	for _, set := range specialSets {
		expressions, err := buildNFTPortClassifierExpressions(set)
		if err != nil {
			return nil, nil, err
		}
		if err := appendRule("qos_classify", expressions); err != nil {
			return nil, nil, err
		}
	}

	for _, set := range portSets {
		groupIndex := -1
		for i := range nssQoSPortRuleGroups {
			if strings.HasPrefix(set.Name, fmt.Sprintf("p%02d_", i)) {
				groupIndex = i
				break
			}
		}
		if groupIndex < 0 {
			return nil, nil, fmt.Errorf("port set %q is not associated with a policy group", set.Name)
		}
		group := nssQoSPortRuleGroups[groupIndex]
		if cfg.FTPHelper && group.FTPSetBefore && set.Offset == 2 {
			if err := appendRule("qos_classify", nftExprFTPHelperPortAssign(set.Offset)); err != nil {
				return nil, nil, err
			}
		}
		if cfg.FTPHelper && group.FTPSetBefore && set.Offset == 0 {
			if err := appendRule("qos_classify", nftExprFTPHelperPortAssign(set.Offset)); err != nil {
				return nil, nil, err
			}
		}
		expressions, err := buildNFTPortClassifierExpressions(set)
		if err != nil {
			return nil, nil, err
		}
		if err := appendRule("qos_classify", expressions); err != nil {
			return nil, nil, err
		}
		if cfg.FTPHelper && group.FTPClassAfter && set.Offset == 0 {
			expressions, err := buildNFTQoSClassMarkExpressions(0xc)
			if err != nil {
				return nil, nil, err
			}
			if err := appendRule("qos_classify", append(nftExprFTPHelperClassify(), expressions...)); err != nil {
				return nil, nil, err
			}
		}
	}

	fallback, err := buildNFTQoSClassMarkExpressions(0x8)
	if err != nil {
		return nil, nil, err
	}
	if err := appendRule("qos_classify", append(nftExprMarkLowByteIs(0), fallback...)); err != nil {
		return nil, nil, err
	}

	// DSCP writer rules are created after classifiers; chain references may
	// legally precede their target chain's rules within the same transaction.
	for _, class := range nssQoSClasses {
		for _, family := range []byte{nfprotoIPv4, nfprotoIPv6} {
			expressions, err := buildNFTDSCPSetExpressions(class, family)
			if err != nil {
				return nil, nil, err
			}
			if err := appendRule("qos_dscp", expressions); err != nil {
				return nil, nil, err
			}
		}
	}

	if cfg.DNSRedirect {
		for _, protocol := range []uint8{nftL4ProtoUDP, nftL4ProtoTCP} {
			expressions, err := buildNFTDNSRedirectExpressions(protocol, uint32(len(allSets)+1))
			if err != nil {
				return nil, nil, err
			}
			if err := appendRule("prerouting_nat", expressions); err != nil {
				return nil, nil, err
			}
		}
	}

	if cfg.PPPoEMSSDevice != "" {
		expressions, err := buildNFTPPPoEMSSClampExpressions(cfg.PPPoEMSSDevice)
		if err != nil {
			return nil, nil, err
		}
		if err := appendRule("forward_mangle", expressions); err != nil {
			return nil, nil, err
		}
	}

	hookBatch, hookACKs, err := buildNSSQoSNativeHookRulesBatch(cfg)
	if err != nil {
		return nil, nil, err
	}
	operations, ackSequences, err = appendNFTBatchOperations(operations, ackSequences, hookBatch, hookACKs)
	if err != nil {
		return nil, nil, fmt.Errorf("append nftables hook rules: %w", err)
	}

	return sealNFTBatch(operations, ackSequences), ackSequences, nil
}

// applyNSSQoSNativeFullBatch submits the complete ruleset as one nf_tables
// transaction and waits for every requested operation ACK. It is intentionally
// not wired into the SQM adapter until a live test on the supported OpenWrt
// kernel matrix has confirmed expression and helper support.
func applyNSSQoSNativeFullBatch(cfg nssQoSRuleConfig) error {
	batch, ackSequences, err := buildNSSQoSNativeFullBatch(cfg)
	if err != nil {
		return fmt.Errorf("build native nftables policy: %w", err)
	}
	fd, err := openNFTNetlinkSocket()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	return submitNFTBatch(
		batch,
		ackSequences,
		func(data []byte) error { return sendNFTNetlink(fd, data) },
		func(sequences []uint32) error { return drainNFTNetlinkAcks(fd, sequences) },
	)
}

// submitNFTBatch keeps the send/ACK ordering testable without requiring
// CAP_NET_ADMIN in the build environment.
func submitNFTBatch(batch []byte, ackSequences []uint32, send func([]byte) error, wait func([]uint32) error) error {
	if len(batch) == 0 {
		return fmt.Errorf("refusing to submit an empty nftables batch")
	}
	if len(ackSequences) == 0 {
		return fmt.Errorf("refusing to submit nftables batch without operation ACKs")
	}
	if send == nil || wait == nil {
		return fmt.Errorf("nftables batch transport is incomplete")
	}
	if err := send(batch); err != nil {
		return fmt.Errorf("send native nftables transaction: %w", err)
	}
	if err := wait(ackSequences); err != nil {
		return fmt.Errorf("native nftables transaction was not acknowledged: %w", err)
	}
	return nil
}

func validateNSSQoSNativeConfig(cfg nssQoSRuleConfig) error {
	if len(cfg.Interfaces) == 0 {
		return fmt.Errorf("no WAN interface match set")
	}
	seen := make(map[string]struct{}, len(cfg.Interfaces))
	for _, iface := range cfg.Interfaces {
		if !nssQoSIfnameRE.MatchString(iface) {
			return fmt.Errorf("invalid WAN interface name %q", iface)
		}
		if _, ok := seen[iface]; ok {
			return fmt.Errorf("duplicate WAN interface %q", iface)
		}
		seen[iface] = struct{}{}
	}
	if cfg.PPPoEMSSDevice != "" && !nssQoSIfnameRE.MatchString(cfg.PPPoEMSSDevice) {
		return fmt.Errorf("invalid PPPoE MSS interface %q", cfg.PPPoEMSSDevice)
	}
	for _, iface := range cfg.DNSRedirectExcl {
		if !nssQoSExcludeRE.MatchString(iface) || len(iface) > 15 {
			return fmt.Errorf("invalid DNS redirect exclusion interface %q", iface)
		}
	}
	return nil
}

func appendNFTBatchOperations(dst []byte, ackSequences []uint32, batch []byte, expectedACKs []uint32) ([]byte, []uint32, error) {
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		return nil, nil, fmt.Errorf("parse component batch: %w", err)
	}
	expected := make(map[uint32]struct{}, len(expectedACKs))
	for _, seq := range expectedACKs {
		if seq == 0 {
			return nil, nil, fmt.Errorf("component batch contains zero ACK sequence")
		}
		if _, exists := expected[seq]; exists {
			return nil, nil, fmt.Errorf("component batch repeats ACK sequence %d", seq)
		}
		expected[seq] = struct{}{}
	}
	found := make(map[uint32]struct{}, len(expected))
	for _, message := range messages {
		if message.Header.Type == nfnetlinkBatchBegin || message.Header.Type == nfnetlinkBatchEnd {
			continue
		}
		if message.Header.Flags&syscall.NLM_F_ACK != 0 {
			if _, ok := expected[message.Header.Seq]; !ok {
				return nil, nil, fmt.Errorf("unexpected ACK-requesting message sequence %d", message.Header.Seq)
			}
			found[message.Header.Seq] = struct{}{}
		}
		dst = append(dst, buildRawNetlinkMessage(message.Header.Type, message.Header.Flags, message.Header.Seq, message.Data)...)
	}
	if len(found) != len(expected) {
		return nil, nil, fmt.Errorf("component batch ACK list mismatch: expected %d, found %d", len(expected), len(found))
	}
	return dst, append(ackSequences, expectedACKs...), nil
}

func sealNFTBatch(operations []byte, ackSequences []uint32) []byte {
	_ = ackSequences // retained in signature to make sealing call sites explicit.
	batchData := appendNFTGenHeader(nil, 0, nfnetlinkSubsystemNFT)
	begin := buildRawNetlinkMessage(nfnetlinkBatchBegin, syscall.NLM_F_REQUEST, nextNFTSequence(), batchData)
	end := buildRawNetlinkMessage(nfnetlinkBatchEnd, syscall.NLM_F_REQUEST, nextNFTSequence(), batchData)
	out := make([]byte, 0, len(begin)+len(operations)+len(end))
	out = append(out, begin...)
	out = append(out, operations...)
	out = append(out, end...)
	return out
}

func buildNFTNewStringSetPayload(table, name string, keyLen uint32, setIDs ...uint32) ([]byte, error) {
	if !validNFTTableName(table) || !validNFTTableName(name) || len(setIDs) > 1 {
		return nil, fmt.Errorf("invalid nftables table or string-set name")
	}
	if len(setIDs) == 1 && setIDs[0] == 0 {
		return nil, fmt.Errorf("nftables string-set %q has zero transaction ID", name)
	}
	if keyLen == 0 || keyLen > 64 {
		return nil, fmt.Errorf("invalid nftables string-set key length %d", keyLen)
	}
	payload := appendNFTGenHeader(nil, nfprotoInet, 0)
	payload = appendNetlinkAttribute(payload, nftaSetTable, append([]byte(table), 0))
	payload = appendNetlinkAttribute(payload, nftaSetName, append([]byte(name), 0))
	payload = appendNFTU32Attribute(payload, nftaSetFlags, nftSetConstant)
	payload = appendNFTU32Attribute(payload, nftaSetKeyType, 0)
	payload = appendNFTU32Attribute(payload, nftaSetKeyLen, keyLen)
	if len(setIDs) == 1 {
		payload = appendNFTU32Attribute(payload, nftaSetID, setIDs[0])
	}
	return payload, nil
}

func buildNFTNewStringSetElemPayload(table, setName string, values []string, keyLen uint32, setIDs ...uint32) ([]byte, error) {
	if !validNFTTableName(table) || !validNFTTableName(setName) || len(values) == 0 || len(setIDs) > 1 {
		return nil, fmt.Errorf("invalid nftables string-set arguments")
	}
	if len(setIDs) == 1 && setIDs[0] == 0 {
		return nil, fmt.Errorf("nftables string-set %q has zero transaction ID", setName)
	}
	elems := make([]byte, 0, len(values)*24)
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		if value == "" || len(value) >= int(keyLen) || strings.ContainsRune(value, '\x00') {
			return nil, fmt.Errorf("invalid string-set value %q", value)
		}
		raw := make([]byte, keyLen)
		copy(raw, value)
		key := appendNetlinkAttribute(nil, nftaDataValue, raw)
		elem := appendNetlinkAttribute(nil, nftaSetElemKey|nlaFlagNested, key)
		elems = appendNetlinkAttribute(elems, nftaListElem|nlaFlagNested, elem)
	}
	payload := appendNFTGenHeader(nil, nfprotoInet, 0)
	payload = appendNetlinkAttribute(payload, nftaSetElemListTable, append([]byte(table), 0))
	payload = appendNetlinkAttribute(payload, nftaSetElemListSet, append([]byte(setName), 0))
	if len(setIDs) == 1 {
		payload = appendNFTU32Attribute(payload, nftaSetElemListSetID, setIDs[0])
	}
	payload = appendNetlinkAttribute(payload, nftaSetElemListElems|nlaFlagNested, elems)
	return payload, nil
}

func buildNFTDNSRedirectExpressions(protocol uint8, setIDs ...uint32) ([][]byte, error) {
	if protocol != nftL4ProtoUDP && protocol != nftL4ProtoTCP {
		return nil, fmt.Errorf("unsupported DNS redirect protocol %d", protocol)
	}
	if len(setIDs) > 1 || (len(setIDs) == 1 && setIDs[0] == 0) {
		return nil, fmt.Errorf("invalid DNS interface-set transaction ID")
	}
	// Only non-WAN/non-excluded ingress interfaces and non-local destinations
	// are redirected. The inverted lookup implements iifname != { ... }.
	expressions := [][]byte{
		nftExprMetaLoad(nftMetaIIFName, nftReg1),
		nftExprLookupWithFlags("dns_ifnames", nftReg1, nftLookupInvert, setIDs...),
		nftExprFibAddrType(nftFibDaddr),
		nftExprCompareNotEqual(nftReg1, nftU32(nftRTNLocal)),
	}
	expressions = append(expressions,
		nftExprMetaLoad(nftMetaL4Proto, nftReg1),
		nftExprCompareEqual(nftReg1, []byte{protocol}),
		nftExprPayloadLoad(nftPayloadTransportHeader, 2, 2, nftReg1),
		nftExprCompareEqual(nftReg1, nftU16(53)),
		nftExprImmediateValue(nftReg1, nftU16(53)),
		nftExprRedirect(nftReg1),
	)
	return expressions, nil
}

func buildNFTPPPoEMSSClampExpressions(device string) ([][]byte, error) {
	if !nssQoSIfnameRE.MatchString(device) {
		return nil, fmt.Errorf("invalid PPPoE MSS interface %q", device)
	}
	expressions, err := nftExprMetaNameMatchExpressions(nftMetaOIFName, device)
	if err != nil {
		return nil, err
	}
	expressions = append(expressions,
		nftExprMetaLoad(nftMetaL4Proto, nftReg1),
		nftExprCompareEqual(nftReg1, []byte{nftL4ProtoTCP}),
		nftExprPayloadLoad(nftPayloadTransportHeader, 13, 1, nftReg1),
		nftExprBitwiseMaskXOR(nftReg1, nftReg1, 1, []byte{0x02}, []byte{0}),
		nftExprCompareEqual(nftReg1, []byte{0x02}),
		nftExprRTLoad(nftRTTCPMSS, nftReg1),
		nftExprExthdrTCPMSSStore(nftReg1),
	)
	return expressions, nil
}

func nftExprCompareNotEqual(source uint32, value []byte) []byte {
	attrs := appendNFTU32Attribute(nil, nftaCmpSReg, source)
	attrs = appendNFTU32Attribute(attrs, nftaCmpOp, 1) // NFT_CMP_NEQ
	data := appendNetlinkAttribute(nil, nftaDataValue, value)
	attrs = appendNetlinkAttribute(attrs, nftaCmpData|nlaFlagNested, data)
	return nftExpr("cmp", attrs)
}

func nftExprLookupWithFlags(set string, source, flags uint32, setIDs ...uint32) []byte {
	attrs := appendNetlinkAttribute(nil, nftaLookupSet, append([]byte(set), 0))
	attrs = appendNFTU32Attribute(attrs, nftaLookupSReg, source)
	if len(setIDs) == 1 && setIDs[0] != 0 {
		attrs = appendNFTU32Attribute(attrs, nftaLookupSetID, setIDs[0])
	}
	attrs = appendNFTU32Attribute(attrs, nftaLookupFlags, flags)
	return nftExpr("lookup", attrs)
}

func nftExprFibAddrType(flags uint32) []byte {
	attrs := appendNFTU32Attribute(nil, nftFibDReg, nftReg1)
	attrs = appendNFTU32Attribute(attrs, nftFibResult, nftFibAddrtype)
	attrs = appendNFTU32Attribute(attrs, nftFibFlags, flags)
	return nftExpr("fib", attrs)
}

func nftExprRedirect(portRegister uint32) []byte {
	attrs := appendNFTU32Attribute(nil, nftaRedirRegProtoMin, portRegister)
	return nftExpr("redir", attrs)
}

func nftExprRTLoad(key, destination uint32) []byte {
	attrs := appendNFTU32Attribute(nil, nftaRTDReg, destination)
	attrs = appendNFTU32Attribute(attrs, nftaRTKey, key)
	return nftExpr("rt", attrs)
}

func nftExprExthdrTCPMSSStore(source uint32) []byte {
	attrs := appendNFTU32Attribute(nil, nftaExthdrSReg, source)
	attrs = appendNetlinkAttribute(attrs, nftaExthdrType, []byte{nftTCPOptionMSS})
	attrs = appendNFTU32Attribute(attrs, nftaExthdrOffset, 2)
	attrs = appendNFTU32Attribute(attrs, nftaExthdrLen, 2)
	attrs = appendNFTU32Attribute(attrs, nftaExthdrOp, nftExthdrTCPOpt)
	return nftExpr("exthdr", attrs)
}

func nftExprVerdict(code int32) []byte {
	verdict := appendNFTU32Attribute(nil, nftaVerdictCode, uint32(code))
	data := appendNetlinkAttribute(nil, nftaDataVerdict|nlaFlagNested, verdict)
	attrs := appendNFTU32Attribute(nil, nftaImmediateDReg, nftRegVerdict)
	attrs = appendNetlinkAttribute(attrs, nftaImmediateData|nlaFlagNested, data)
	return nftExpr("immediate", attrs)
}

func buildNFTConntrackFTPHelperObjectPayload(table, name string) ([]byte, error) {
	if !validNFTTableName(table) || !validNFTTableName(name) {
		return nil, fmt.Errorf("invalid conntrack helper object name")
	}
	helper := appendNetlinkAttribute(nil, nftaCTHelperName, []byte("ftp\x00"))
	// Omitting L3PROTO makes the kernel inherit NFPROTO_INET from the table
	// context, which acquires both the IPv4 and IPv6 FTP helper implementations.
	helper = appendNetlinkAttribute(helper, nftaCTHelperL4Proto, []byte{nftL4ProtoTCP})

	payload := appendNFTGenHeader(nil, nfprotoInet, 0)
	payload = appendNetlinkAttribute(payload, nftaObjectTable, append([]byte(table), 0))
	payload = appendNetlinkAttribute(payload, nftaObjectName, append([]byte(name), 0))
	payload = appendNFTU32Attribute(payload, nftaObjectType, nftObjectCTHelper)
	payload = appendNetlinkAttribute(payload, nftaObjectData|nlaFlagNested, helper)
	return payload, nil
}

func nftExprFTPHelperPortAssign(offset uint32) [][]byte {
	return [][]byte{
		nftExprMetaLoad(nftMetaL4Proto, nftReg1),
		nftExprCompareEqual(nftReg1, []byte{nftL4ProtoTCP}),
		nftExprPayloadLoad(nftPayloadTransportHeader, offset, 2, nftReg1),
		nftExprCompareEqual(nftReg1, nftU16(21)),
		nftExpr("objref", func() []byte {
			attrs := appendNFTU32Attribute(nil, 1, nftObjectCTHelper)
			attrs = appendNetlinkAttribute(attrs, 2, []byte("ftp_helper\x00"))
			return attrs
		}()),
	}
}

func nftExprFTPHelperClassify() [][]byte {
	helperName := make([]byte, 16)
	copy(helperName, "ftp")
	return [][]byte{
		nftExprCTLoad(nftCTHelper, nftReg1),
		nftExprCompareEqual(nftReg1, helperName),
	}
}
