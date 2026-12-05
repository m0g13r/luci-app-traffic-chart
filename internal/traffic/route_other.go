//go:build !linux

package traffic

import "fmt"

func readDefaultRouteSnapshot(family int) ([]byte, error) {
	return nil, fmt.Errorf("route collection requires Linux NETLINK_ROUTE")
}

func readIPv6GlobalRouteSnapshot() ([]byte, error) {
	return nil, fmt.Errorf("route collection requires Linux NETLINK_ROUTE")
}
