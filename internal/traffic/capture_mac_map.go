package traffic

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// loadCaptureMACMap refreshes the capture-derived IP-to-MAC cache. The
// capture worker writes a canonical address and unicast MAC per line, with
// an optional third VLAN-ID column. The modification-time guard keeps this
// read out of the hot path when the map has not changed.
func (a *Aggregator) loadCaptureMACMap() {
	if a == nil {
		return
	}
	if snapshot := a.captureMetadataForPoll(); snapshot != nil && snapshot.CaptureMACPublished {
		if snapshot.CaptureMACGeneration != a.captureMACGeneration {
			a.captureMACs = snapshot.CaptureMACs
			a.captureMACGeneration = snapshot.CaptureMACGeneration
		}
		return
	}
	if a.cfg.OutputDir == "" {
		return
	}
	path := filepath.Join(a.cfg.OutputDir, captureMACMapFile)
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			a.captureMACs = nil
			a.captureMACModTime = time.Time{}
		}
		return
	}
	if info.ModTime().Equal(a.captureMACModTime) {
		return
	}
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()

	loaded := make(map[string]string)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), "\t")
		if len(fields) != 2 && len(fields) != 3 {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(fields[0]))
		if err != nil || !ip.IsValid() {
			continue
		}
		mac := normalizeMAC(fields[1])
		if mac == "" {
			continue
		}
		var vlanID uint16
		vlanKnown := len(fields) == 3
		if vlanKnown {
			value, parseErr := strconv.ParseUint(strings.TrimSpace(fields[2]), 10, 12)
			if parseErr != nil || value > 4095 {
				continue
			}
			vlanID = uint16(value)
		}
		loaded[captureMACMapKey(ip, vlanID, vlanKnown)] = mac
	}
	if err := scanner.Err(); err != nil {
		return
	}
	a.captureMACs = loaded
	a.captureMACModTime = info.ModTime()
}

// captureMACMapKey keeps addresses observed on different VLANs distinct.
// A two-column legacy map remains the unscoped fallback for older capture
// generations and deployments that did not have VLAN ancillary data.
// newCaptureMACKey normalizes fields that are not part of the unscoped key.
// This mirrors captureMACMapKey: VLAN ID is ignored unless ancillary metadata
// confirmed that a VLAN tag was observed.
func newCaptureMACKey(ip netip.Addr, vlanID uint16, vlanKnown bool) captureMACKey {
	if !vlanKnown {
		vlanID = 0
	}
	return captureMACKey{ip: ip, vlanID: vlanID, vlanKnown: vlanKnown}
}

func captureMACMapKey(ip netip.Addr, vlanID uint16, vlanKnown bool) string {
	key := hostIdentityAddrKey(ip)
	if key == "" || !vlanKnown {
		return key
	}
	return "vlan:" + strconv.Itoa(int(vlanID)) + "|" + key
}

func (a *Aggregator) captureMACForFlow(ip netip.Addr, vlanID uint16, hasVLANID bool) string {
	if a == nil || !ip.IsValid() || a.captureMACs == nil {
		return ""
	}
	if hasVLANID {
		if mac := a.captureMACs[captureMACMapKey(ip, vlanID, true)]; mac != "" {
			return mac
		}
	}
	return a.captureMACs[captureMACMapKey(ip, 0, false)]
}
