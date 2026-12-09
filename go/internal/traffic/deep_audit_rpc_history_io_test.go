package traffic

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestDeepAuditRPCHistoryPropagatesArchiveReadFailure(t *testing.T) {
	dir := t.TempDir()
	// A directory at the history path reliably reproduces a read failure
	// (EISDIR), independently of the test process' effective uid/capabilities.
	if err := os.Mkdir(filepath.Join(dir, "history.json"), 0700); err != nil {
		t.Fatal(err)
	}
	var reply bytes.Buffer
	err := rpcHistory(&reply, dir, rpcHistoryRequest{Tier: "5m"})
	if err == nil {
		t.Fatalf("archive I/O failure was reported as successful empty history: %s", reply.String())
	}
}

func TestDeepAuditRPCHistoryPropagatesDailySnapshotReadFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "history_1d.json"), []byte("[\n]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// As above, this deterministically produces EISDIR for the optional current
	// daily snapshot while leaving the closed archive readable.
	if err := os.Mkdir(historyCurrentSnapshotPath(dir, 2), 0700); err != nil {
		t.Fatal(err)
	}
	var reply bytes.Buffer
	err := rpcHistory(&reply, dir, rpcHistoryRequest{Tier: "1d"})
	if err == nil {
		t.Fatalf("daily snapshot I/O failure was silently omitted from a successful response: %s", reply.String())
	}
}
