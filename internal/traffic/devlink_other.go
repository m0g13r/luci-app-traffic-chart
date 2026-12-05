//go:build !linux

package traffic

import "errors"

type devlinkDeviceParams struct {
	ID     string
	Values map[string]string
}

type devlinkPort struct {
	DeviceID string
	Netdev   string
}

func readDevlinkParameters() ([]devlinkDeviceParams, error) {
	return nil, errors.New("devlink generic netlink is only available on Linux")
}

func readDevlinkPorts() ([]devlinkPort, error) {
	return nil, errors.New("devlink generic netlink is only available on Linux")
}
