//go:build !linux

package traffic

import "fmt"

func readInterfaceAddressSnapshot(override string) ([]byte, error) {
	return nil, fmt.Errorf("interface address collection requires Linux NETLINK_ROUTE")
}
