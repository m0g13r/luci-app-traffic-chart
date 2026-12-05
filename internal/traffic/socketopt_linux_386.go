//go:build linux && 386

package traffic

import (
	"runtime"
	"syscall"
	"unsafe"
)

const linuxSocketcallSetSockopt = 14

// 32-bit x86 Linux exposes socket options through socketcall(2), not a direct
// SYS_SETSOCKOPT entry. Keep the same five arguments and ABI-width layout.
func setSockoptPointer(fd, level, option int, value unsafe.Pointer, length uintptr) error {
	args := [...]uintptr{
		uintptr(fd), uintptr(level), uintptr(option), uintptr(value), length,
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_SOCKETCALL,
		linuxSocketcallSetSockopt,
		uintptr(unsafe.Pointer(&args[0])), 0,
	)
	runtime.KeepAlive(args)
	runtime.KeepAlive(value)
	if errno != 0 {
		return errno
	}
	return nil
}
