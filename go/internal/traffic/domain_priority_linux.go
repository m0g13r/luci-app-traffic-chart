//go:build linux

package traffic

import "syscall"

// lowerDomainUpdatePriority mirrors the original updater's `nice -n 19`.
// Failure is intentionally non-fatal: the shell original also continued when
// nice was missing or the priority adjustment was rejected.
func lowerDomainUpdatePriority() error {
	return syscall.Setpriority(syscall.PRIO_PROCESS, 0, 19)
}
