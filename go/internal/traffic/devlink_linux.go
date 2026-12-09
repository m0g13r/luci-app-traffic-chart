//go:build linux

package traffic

import (
	"fmt"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	devlinkFamilyName      = "devlink"
	devlinkVersion         = 1
	devlinkCommandPortGet  = 5
	devlinkCommandParamGet = 40

	devlinkAttrBusName         = 1
	devlinkAttrDevName         = 2
	devlinkAttrPortNetdevName  = 7
	devlinkAttrParam           = 80
	devlinkAttrParamName       = 81
	devlinkAttrParamType       = 83
	devlinkAttrParamValue      = 85
	devlinkAttrParamValueData  = 86
	devlinkAttrParamValueCmode = 87
	devlinkParamCmodeRuntime   = 0
)

type devlinkClient struct {
	fd       int
	familyID uint16
	sequence uint32
}

type devlinkDeviceParams struct {
	ID     string
	Values map[string]string
}

type devlinkPort struct {
	DeviceID string
	Netdev   string
}

func openDevlinkClient() (*devlinkClient, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkGenericProtocol)
	if err != nil {
		return nil, fmt.Errorf("open devlink generic-netlink socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("bind devlink generic-netlink socket: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	timeout := syscall.NsecToTimeval((5 * time.Second).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("set devlink generic-netlink timeout: %w", err)
	}
	client := &devlinkClient{fd: fd}
	family, err := client.resolveFamily(devlinkFamilyName)
	if err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	client.familyID = family
	return client, nil
}

func (c *devlinkClient) Close() error { return syscall.Close(c.fd) }

func (c *devlinkClient) request(familyID uint16, command byte, flags uint16, attributes []byte, dump bool) ([]syscall.NetlinkMessage, error) {
	c.sequence++
	if c.sequence == 0 {
		c.sequence++
	}
	sequence := c.sequence
	request := buildGenericNetlinkRequest(familyID, command, devlinkVersion, flags, sequence, attributes)
	if err := syscall.Sendto(c.fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("send devlink request: %w", err)
	}
	var result []syscall.NetlinkMessage
	buffer := make([]byte, 1<<20)
	for {
		n, from, err := syscall.Recvfrom(c.fd, buffer, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("receive devlink response: %w", err)
		}
		if sender, ok := from.(*syscall.SockaddrNetlink); ok && sender.Pid != 0 {
			continue
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil {
			return nil, fmt.Errorf("parse devlink response: %w", err)
		}
		done := false
		for _, message := range messages {
			if message.Header.Seq != sequence {
				continue
			}
			if message.Header.Flags&netlinkDumpIntr != 0 {
				return nil, fmt.Errorf("devlink dump was interrupted")
			}
			switch message.Header.Type {
			case syscall.NLMSG_NOOP:
				continue
			case syscall.NLMSG_DONE:
				if len(message.Data) >= 4 {
					code := int32(hostNativeEndian.Uint32(message.Data[:4]))
					if code < 0 {
						return nil, fmt.Errorf("devlink dump: %w", syscall.Errno(-code))
					}
				}
				done = true
			case syscall.NLMSG_OVERRUN:
				return nil, fmt.Errorf("devlink receive overrun")
			case syscall.NLMSG_ERROR:
				if len(message.Data) < 4 {
					return nil, fmt.Errorf("short devlink netlink error response")
				}
				code := int32(hostNativeEndian.Uint32(message.Data[:4]))
				if code != 0 {
					return nil, fmt.Errorf("devlink request: %w", syscall.Errno(-code))
				}
			default:
				result = append(result, message)
			}
		}
		if done || (!dump && len(result) > 0) {
			return result, nil
		}
	}
}

func (c *devlinkClient) resolveFamily(name string) (uint16, error) {
	attrs := appendGenericAttribute(nil, genlControlFamilyNameAttr, append([]byte(name), 0))
	messages, err := c.request(genlControlFamilyID, genlControlGetFamily, syscall.NLM_F_REQUEST, attrs, false)
	if err != nil {
		return 0, fmt.Errorf("resolve generic-netlink family %q: %w", name, err)
	}
	for _, message := range messages {
		_, attrs, err := splitGenericNetlinkPayload(message.Data)
		if err != nil {
			return 0, err
		}
		for _, attr := range attrs {
			if attr.Type == genlControlFamilyIDAttr && len(attr.Value) >= 2 {
				return hostNativeEndian.Uint16(attr.Value[:2]), nil
			}
		}
	}
	return 0, fmt.Errorf("generic-netlink family %q missing from response", name)
}

func readDevlinkParameters() ([]devlinkDeviceParams, error) {
	client, err := openDevlinkClient()
	if err != nil {
		return nil, err
	}
	defer client.Close()
	messages, err := client.request(client.familyID, devlinkCommandParamGet, syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP, nil, true)
	if err != nil {
		return nil, fmt.Errorf("dump devlink parameters: %w", err)
	}
	var devices []devlinkDeviceParams
	for _, message := range messages {
		device, ok, err := parseDevlinkParameterMessage(message.Data)
		if err != nil {
			return nil, err
		}
		if ok {
			devices = append(devices, device)
		}
	}
	return devices, nil
}

func readDevlinkPorts() ([]devlinkPort, error) {
	client, err := openDevlinkClient()
	if err != nil {
		return nil, err
	}
	defer client.Close()
	messages, err := client.request(client.familyID, devlinkCommandPortGet, syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP, nil, true)
	if err != nil {
		return nil, fmt.Errorf("dump devlink ports: %w", err)
	}
	var ports []devlinkPort
	for _, message := range messages {
		port, ok, err := parseDevlinkPortMessage(message.Data)
		if err != nil {
			return nil, err
		}
		if ok {
			ports = append(ports, port)
		}
	}
	return ports, nil
}

func parseDevlinkParameterMessage(payload []byte) (devlinkDeviceParams, bool, error) {
	_, attrs, err := splitGenericNetlinkPayload(payload)
	if err != nil {
		return devlinkDeviceParams{}, false, fmt.Errorf("parse devlink parameter message: %w", err)
	}
	var bus, name string
	for _, attr := range attrs {
		switch attr.Type {
		case devlinkAttrBusName:
			bus = strings.TrimRight(string(attr.Value), "\x00")
		case devlinkAttrDevName:
			name = strings.TrimRight(string(attr.Value), "\x00")
		}
	}
	if bus == "" || name == "" {
		return devlinkDeviceParams{}, false, nil
	}
	device := devlinkDeviceParams{ID: bus + "/" + name, Values: make(map[string]string)}
	for _, attr := range attrs {
		if attr.Type != devlinkAttrParam {
			continue
		}
		paramAttrs, err := parseGenericNetlinkAttributes(attr.Value)
		if err != nil {
			return devlinkDeviceParams{}, false, fmt.Errorf("parse devlink parameter attributes: %w", err)
		}
		paramName := ""
		paramType := -1
		var selected string
		selectedRuntime := false
		for _, paramAttr := range paramAttrs {
			if paramAttr.Type == devlinkAttrParamName {
				paramName = strings.TrimRight(string(paramAttr.Value), "\x00")
			}
			if paramAttr.Type == devlinkAttrParamType && len(paramAttr.Value) > 0 {
				paramType = int(paramAttr.Value[0])
			}
			if paramAttr.Type != devlinkAttrParamValue {
				continue
			}
			valueAttrs, err := parseGenericNetlinkAttributes(paramAttr.Value)
			if err != nil {
				return devlinkDeviceParams{}, false, fmt.Errorf("parse devlink parameter value: %w", err)
			}
			var value string
			mode := -1
			for _, valueAttr := range valueAttrs {
				switch valueAttr.Type {
				case devlinkAttrParamValueData:
					value = decodeDevlinkValue(valueAttr.Value, paramType)
				case devlinkAttrParamValueCmode:
					if len(valueAttr.Value) > 0 {
						mode = int(valueAttr.Value[0])
					}
				}
			}
			if mode == devlinkParamCmodeRuntime {
				selected, selectedRuntime = value, true
			} else if !selectedRuntime && selected == "" {
				selected = value
			}
		}
		if paramName != "" && selected != "" {
			device.Values[paramName] = selected
		}
	}
	return device, true, nil
}

func decodeDevlinkValue(raw []byte, paramType int) string {
	if len(raw) == 0 {
		return ""
	}
	switch paramType {
	case 0: // DEVLINK_PARAM_TYPE_U8
		return strconv.FormatUint(uint64(raw[0]), 10)
	case 1: // DEVLINK_PARAM_TYPE_U16
		if len(raw) >= 2 {
			return strconv.FormatUint(uint64(hostNativeEndian.Uint16(raw[:2])), 10)
		}
	case 2: // DEVLINK_PARAM_TYPE_U32
		if len(raw) >= 4 {
			return strconv.FormatUint(uint64(hostNativeEndian.Uint32(raw[:4])), 10)
		}
	case 3: // DEVLINK_PARAM_TYPE_STRING
		return strings.TrimRight(string(raw), "\x00")
	case 4: // DEVLINK_PARAM_TYPE_BOOL
		return strconv.FormatBool(raw[0] != 0)
	}
	if raw[len(raw)-1] == 0 {
		return strings.TrimRight(string(raw), "\x00")
	}
	return strings.TrimSpace(string(raw))
}

func parseDevlinkPortMessage(payload []byte) (devlinkPort, bool, error) {
	_, attrs, err := splitGenericNetlinkPayload(payload)
	if err != nil {
		return devlinkPort{}, false, fmt.Errorf("parse devlink port message: %w", err)
	}
	var bus, name, netdev string
	for _, attr := range attrs {
		switch attr.Type {
		case devlinkAttrBusName:
			bus = strings.TrimRight(string(attr.Value), "\x00")
		case devlinkAttrDevName:
			name = strings.TrimRight(string(attr.Value), "\x00")
		case devlinkAttrPortNetdevName:
			netdev = strings.TrimRight(string(attr.Value), "\x00")
		}
	}
	if bus == "" || name == "" || netdev == "" {
		return devlinkPort{}, false, nil
	}
	return devlinkPort{DeviceID: bus + "/" + name, Netdev: netdev}, true, nil
}

func devlinkDeviceForNetdev(ports []devlinkPort, netdev string) string {
	for _, port := range ports {
		if port.Netdev == netdev {
			return port.DeviceID
		}
	}
	return ""
}
