//go:build !linux

package traffic

// The OpenWrt updater only runs on Linux. Keep other builds compilable without
// introducing a platform-specific process-priority dependency.
func lowerDomainUpdatePriority() error { return nil }
