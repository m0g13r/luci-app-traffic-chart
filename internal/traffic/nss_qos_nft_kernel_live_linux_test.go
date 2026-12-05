//go:build linux

package traffic

import (
	"errors"
	"os"
	"syscall"
	"testing"
)

// TestNSSQoSNativeKernelLive performs real NETLINK_NETFILTER mutations. It is
// opt-in because it needs CAP_NET_ADMIN; run it inside a disposable network
// namespace with TRAFFICCHART_LIVE_NFT_TEST=1.
func TestNSSQoSNativeKernelLive(t *testing.T) {
	if os.Getenv("TRAFFICCHART_LIVE_NFT_TEST") != "1" {
		t.Skip("set TRAFFICCHART_LIVE_NFT_TEST=1 in an isolated netns to run kernel integration tests")
	}
	cfg := nssQoSRuleConfig{
		Interfaces:     []string{"lo", "eth0"},
		PPPoEMSSDevice: "eth0",
		BulkBytes:      314572800,
		FTPHelper:      true,
		TTLFix:         true,
	}
	if err := applyNSSQoSNativeFullBatch(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := nftDeleteTable(nfprotoInet, "qos_custom"); err != nil {
			t.Errorf("cleanup native table: %v", err)
		}
	})
	exists, err := nftTableExists(nfprotoInet, "qos_custom")
	if err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatal("native table missing after successful kernel transaction")
	}

	// A second complete transaction exercises in-place table replacement.
	cfg.ReplaceExisting = true
	if err := applyNSSQoSNativeFullBatch(cfg); err != nil {
		t.Fatalf("replace existing native policy: %v", err)
	}
	exists, err = nftTableExists(nfprotoInet, "qos_custom")
	if err != nil || !exists {
		t.Fatalf("table after replacement: exists=%v err=%v", exists, err)
	}

	// Append a deliberately invalid final operation to the replacement batch.
	// nf_tables must roll back the earlier DELTABLE/NEWTABLE and all mutations.
	batch, ackSequences, err := buildNSSQoSNativeFullBatch(cfg)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseNetlinkMessage(batch)
	if err != nil {
		t.Fatal(err)
	}
	var operations []byte
	for _, message := range messages {
		if message.Header.Type == nfnetlinkBatchBegin || message.Header.Type == nfnetlinkBatchEnd {
			continue
		}
		operations = append(operations, buildRawNetlinkMessage(message.Header.Type, message.Header.Flags, message.Header.Seq, message.Data)...)
	}
	badPayload, err := buildNFTNewRulePayload("qos_custom", "missing_chain", [][]byte{nftExprVerdict(netfilterAccept)})
	if err != nil {
		t.Fatal(err)
	}
	badSequence := nextNFTSequence()
	badFlags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | syscall.NLM_F_CREATE | syscall.NLM_F_APPEND)
	operations = append(operations, buildRawNetlinkMessage((nfnetlinkSubsystemNFT<<8)|nftMessageNewRule, badFlags, badSequence, badPayload)...)
	ackSequences = append(ackSequences, badSequence)
	failedBatch := sealNFTBatch(operations, ackSequences)
	fd, err := openNFTNetlinkSocket()
	if err != nil {
		t.Fatal(err)
	}
	rollbackErr := submitNFTBatch(
		failedBatch,
		ackSequences,
		func(data []byte) error { return sendNFTNetlink(fd, data) },
		func(sequences []uint32) error { return drainNFTNetlinkAcks(fd, sequences) },
	)
	_ = syscall.Close(fd)
	if !errors.Is(rollbackErr, syscall.ENOENT) {
		t.Fatalf("invalid replacement transaction error = %v, want ENOENT", rollbackErr)
	}
	exists, err = nftTableExists(nfprotoInet, "qos_custom")
	if err != nil || !exists {
		t.Fatalf("table after rejected transaction: exists=%v err=%v; want previous table preserved", exists, err)
	}
	chainExists, err := nftKernelChainExists("qos_custom", "qos_classify")
	if err != nil || !chainExists {
		t.Fatalf("chain after rejected transaction: exists=%v err=%v; want previous qos_classify chain preserved", chainExists, err)
	}
}

func nftKernelChainExists(table, chain string) (bool, error) {
	const nftMessageGetChain = 4
	sequence := nextNFTSequence()
	payload := appendNFTGenHeader(nil, nfprotoInet, 0)
	payload = appendNetlinkAttribute(payload, nftaChainTable, append([]byte(table), 0))
	payload = appendNetlinkAttribute(payload, nftaChainName, append([]byte(chain), 0))
	request := buildRawNetlinkMessage((nfnetlinkSubsystemNFT<<8)|nftMessageGetChain, syscall.NLM_F_REQUEST, sequence, payload)
	fd, err := openNFTNetlinkSocket()
	if err != nil {
		return false, err
	}
	defer syscall.Close(fd)
	if err := sendNFTNetlink(fd, request); err != nil {
		return false, err
	}
	buffer := make([]byte, 4096)
	for {
		n, from, err := syscall.Recvfrom(fd, buffer, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return false, err
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); ok && sender.Pid != 0 {
			continue
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil {
			return false, err
		}
		for _, message := range messages {
			if message.Header.Seq != sequence {
				continue
			}
			if message.Header.Type == syscall.NLMSG_ERROR {
				code, err := parseNFTNetlinkError(message.Data)
				if err != nil {
					return false, err
				}
				if code == nil || *code == 0 {
					continue
				}
				if *code == syscall.ENOENT {
					return false, nil
				}
				return false, *code
			}
			if message.Header.Type == (nfnetlinkSubsystemNFT<<8)|nftMessageNewChain {
				return true, nil
			}
		}
	}
}

// DNS redirect depends on both nft_fib and nft_redir kernel expressions
// (OpenWrt packages kmod-nft-fib and kmod-nft-nat). This dedicated opt-in test
// submits the complete production rule and reports a clear skip if either
// expression is unavailable.
func TestNSSQoSNativeDNSFibKernelLive(t *testing.T) {
	if os.Getenv("TRAFFICCHART_LIVE_NFT_TEST") != "1" {
		t.Skip("set TRAFFICCHART_LIVE_NFT_TEST=1 in an isolated netns to run kernel integration tests")
	}
	cfg := nssQoSRuleConfig{Interfaces: []string{"lo"}, DNSRedirect: true}
	err := applyNSSQoSNativeFullBatch(cfg)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			const reason = "kernel lacks nft_fib and/or nft_redir expression; install the matching kmod-nft-fib and kmod-nft-nat packages on OpenWrt"
			if os.Getenv("TRAFFICCHART_REQUIRE_NFT_FIB") == "1" {
				t.Fatalf("required DNS-FIB kernel integration is unavailable: %s", reason)
			}
			t.Skip(reason)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := nftDeleteTable(nfprotoInet, "qos_custom"); err != nil {
			t.Errorf("cleanup native DNS table: %v", err)
		}
	})
}
