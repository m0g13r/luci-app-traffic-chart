//go:build linux && !386

package traffic

import (
	"runtime"
	"syscall"
	"unsafe"
)

// setSockoptPointer uses the direct Linux setsockopt syscall available on
// every supported Linux Go target except 386 (which uses socketcall).
func setSockoptPointer(fd, level, option int, value unsafe.Pointer, length uintptr) error {
	_, _, errno := syscall.Syscall6(
		syscall.SYS_SETSOCKOPT,
		uintptr(fd), uintptr(level), uintptr(option), uintptr(value), length, 0,
	)
	runtime.KeepAlive(value)
	if errno != 0 {
		return errno
	}
	return nil
}
