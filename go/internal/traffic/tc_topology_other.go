//go:build !linux

package traffic

import "fmt"

func readTCClassSnapshot(override, device string) ([]byte, error) {
	return nil, fmt.Errorf("traffic-control class collection requires Linux NETLINK_ROUTE")
}

func readTCFilterSnapshot(override, device, direction string) ([]byte, error) {
	return nil, fmt.Errorf("traffic-control filter collection requires Linux NETLINK_ROUTE")
}
