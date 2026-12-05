package traffic

import (
	"context"
	"errors"
	"io"
	"os"
)

// runWithContextInput is split out so cancellation/close behavior can be
// tested without sending process-wide signals. Closing an os.File or pipe
// reader unblocks a pending Scan/Read in the worker goroutine.
func runWithContextInput(ctx context.Context, input io.ReadCloser, run func(io.Reader) error) error {
	finished := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = input.Close()
		case <-finished:
		}
	}()

	err := run(input)
	close(finished)
	<-watchDone
	if ctx.Err() != nil && (err == nil || errors.Is(err, os.ErrClosed) || errors.Is(err, io.ErrClosedPipe)) {
		// The input was deliberately closed to perform a graceful shutdown.
		// Ignore only the expected close error; real parser or final-flush
		// failures must still reach the caller.
		return nil
	}
	return err
}
