package traffic

import (
	"context"
	"io"
	"testing"
	"time"
)

func TestRunWithContextInputClosesBlockedReader(t *testing.T) {
	reader, writer := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- runWithContextInput(ctx, reader, func(input io.Reader) error {
			_, err := io.Copy(io.Discard, input)
			return err
		})
	}()

	// The copy blocks until shutdown closes the reader.
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("signal-aware reader should treat cancellation as graceful EOF, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("reader did not unblock after context cancellation")
	}
	_ = writer.Close()
}

func TestRunWithContextInputPreservesNormalEOF(t *testing.T) {
	reader, writer := io.Pipe()
	go func() {
		_, _ = io.WriteString(writer, "complete stream\n")
		_ = writer.Close()
	}()

	var got string
	err := runWithContextInput(context.Background(), reader, func(input io.Reader) error {
		b, err := io.ReadAll(input)
		got = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got != "complete stream\n" {
		t.Fatalf("normal stream = %q", got)
	}
}
