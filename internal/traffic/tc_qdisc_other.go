//go:build !linux

package traffic

import "fmt"

func readTCQdiscSnapshot(override, device string, stats bool) ([]byte, error) {
	return nil, fmt.Errorf("traffic-control collection requires Linux NETLINK_ROUTE")
}
