//go:build linux

package traffic

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestIsNSSIFBModuleFilename(t *testing.T) {
	for _, name := range []string{"nss-ifb.ko", "nss_ifb.ko", "nss-ifb.ko.gz", "nss-ifb.ko.xz"} {
		if !isNSSIFBModuleFilename(name) {
			t.Errorf("%q should identify nss_ifb", name)
		}
	}
	for _, name := range []string{"nss_qdisc.ko", "other.ko"} {
		if isNSSIFBModuleFilename(name) {
			t.Errorf("%q should not identify nss_ifb", name)
		}
	}
}

func TestFindNSSIFBModuleFromModulesDep(t *testing.T) {
	root := t.TempDir()
	moduleRel := "kernel/drivers/net/nss-ifb.ko"
	modulePath := filepath.Join(root, moduleRel)
	if err := os.MkdirAll(filepath.Dir(modulePath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(modulePath, []byte("module-image"), 0600); err != nil {
		t.Fatal(err)
	}
	dep := "kernel/drivers/net/nss-ifb.ko: kernel/drivers/net/nss-common.ko\n" +
		"kernel/drivers/net/other.ko:\n" +
		"kernel/drivers/net/unrelated.ko.xz:\n"
	if err := os.WriteFile(filepath.Join(root, "modules.dep"), []byte(dep), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NSS_MODULE_ROOT", root)

	got, err := findNSSIFBModule()
	if err != nil {
		t.Fatal(err)
	}
	if got != modulePath {
		t.Fatalf("findNSSIFBModule() = %q, want %q", got, modulePath)
	}
}

func TestFindNSSIFBModuleRejectsPathTraversal(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "modules.dep"), []byte("../nss-ifb.ko:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NSS_MODULE_ROOT", root)
	if _, err := findNSSIFBModule(); err == nil {
		t.Fatal("expected missing module error")
	}
}

func TestReadNSSModuleImagePlainAndGzip(t *testing.T) {
	want := []byte("test kernel module")
	plain := filepath.Join(t.TempDir(), "nss-ifb.ko")
	if err := os.WriteFile(plain, want, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readNSSModuleImage(plain)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("plain module image = %q, want %q", got, want)
	}

	compressed := plain + ".gz"
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(want); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(compressed, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	got, err = readNSSModuleImage(compressed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("gzip module image = %q, want %q", got, want)
	}
}

func TestBuildRawNFTTableRequest(t *testing.T) {
	data := appendNFTGenHeader(nil, nfprotoInet, 0)
	data = appendNetlinkAttribute(data, nftaTableName, []byte("qos_custom\x00"))
	message := buildRawNetlinkMessage((nfnetlinkSubsystemNFT<<8)|nftMessageGetTable, 1, 1234, data)
	if got := hostNativeEndian.Uint32(message[:4]); int(got) != 16+len(data) {
		t.Fatalf("nlmsg_len = %d, want %d", got, 16+len(data))
	}
	if got := hostNativeEndian.Uint16(message[4:6]); got != (nfnetlinkSubsystemNFT<<8)|nftMessageGetTable {
		t.Fatalf("nlmsg_type = %#x", got)
	}
	if got := hostNativeEndian.Uint32(message[8:12]); got != 1234 {
		t.Fatalf("nlmsg_seq = %d", got)
	}
	if got := message[16]; got != nfprotoInet {
		t.Fatalf("nfgen_family = %d, want %d", got, nfprotoInet)
	}
	if got := binary.BigEndian.Uint16(message[18:20]); got != 0 {
		t.Fatalf("nfgen_res_id = %d, want 0", got)
	}
	attr := message[20:]
	if got := hostNativeEndian.Uint16(attr[:2]); int(got) != 4+len("qos_custom\x00") {
		t.Fatalf("nfta length = %d", got)
	}
	if got := hostNativeEndian.Uint16(attr[2:4]); got != nftaTableName {
		t.Fatalf("nfta type = %d, want %d", got, nftaTableName)
	}
	if got := string(bytes.TrimRight(attr[4:4+len("qos_custom\x00")], "\x00")); got != "qos_custom" {
		t.Fatalf("table name = %q", got)
	}
}

func TestNFTBatchUsesTransactionalBeginOperationEnd(t *testing.T) {
	batchData := appendNFTGenHeader(nil, 0, nfnetlinkSubsystemNFT)
	opData := appendNFTGenHeader(nil, nfprotoInet, 0)
	opData = appendNetlinkAttribute(opData, nftaTableName, []byte("qos_custom\x00"))
	opData = appendNetlinkAttribute(opData, nftaTableFlags, make([]byte, 4))
	messages := [][]byte{
		buildRawNetlinkMessage(nfnetlinkBatchBegin, 1, 1, batchData),
		buildRawNetlinkMessage((nfnetlinkSubsystemNFT<<8)|nftMessageDelTable, 1, 2, opData),
		buildRawNetlinkMessage(nfnetlinkBatchEnd, 1, 3, batchData),
	}
	for i, message := range messages {
		if hostNativeEndian.Uint32(message[0:4]) != uint32(len(message)) {
			t.Fatalf("message %d length mismatch", i)
		}
	}
	if got := hostNativeEndian.Uint16(messages[0][4:6]); got != nfnetlinkBatchBegin {
		t.Fatalf("first message type = %#x", got)
	}
	if got := hostNativeEndian.Uint16(messages[1][4:6]); got != (nfnetlinkSubsystemNFT<<8)|nftMessageDelTable {
		t.Fatalf("operation type = %#x", got)
	}
	if got := hostNativeEndian.Uint16(messages[2][4:6]); got != nfnetlinkBatchEnd {
		t.Fatalf("last message type = %#x", got)
	}
}

func TestValidNFTTableName(t *testing.T) {
	for _, name := range []string{"qos_custom", "filter"} {
		if !validNFTTableName(name) {
			t.Errorf("%q should be accepted", name)
		}
	}
	for _, name := range []string{"", "bad/name", "bad name", "bad\x00name"} {
		if validNFTTableName(name) {
			t.Errorf("%q should be rejected", name)
		}
	}
}
