//go:build linux

package traffic

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const defaultConntrackProcFile = "/proc/net/nf_conntrack"

type procSecurityAssociation struct {
	protocol string
	src      netip.Addr
	dst      netip.Addr
	replySrc netip.Addr
	replyDst netip.Addr
	zone     string
	bytes    [2]uint64
	packets  [2]uint64
	spi      string
}

func conntrackProcFilePath() string {
	if path := os.Getenv("CT_FILE"); path != "" {
		return path
	}
	return defaultConntrackProcFile
}

// annotateSecurityAssociationSPIs restores the identity used by the shipped
// trafficchart-agg AWK program. Its parse_pass() appends the first spi= token
// from each ESP/AH procfs row to the tuple key. Standard ctnetlink does not
// expose that procfs token, so CTA_ID alone is not an exact replacement.
//
// Rows are first grouped by protocol, both address tuples and zone. When a
// group contains multiple SAs, the directional packet/byte counters must
// identify a unique procfs row; an ambiguous or incomplete match is an error,
// never a guessed identity.
func annotateSecurityAssociationSPIs(flows []Flow, reader io.Reader) error {
	indices := make(map[string][]int)
	for i := range flows {
		if !isSecurityAssociationProtocol(flows[i].Protocol) {
			continue
		}
		indices[procSAKeyForFlow(flows[i])] = append(indices[procSAKeyForFlow(flows[i])], i)
	}
	if len(indices) == 0 {
		return nil
	}
	if reader == nil {
		return errors.New("procfs conntrack reader is nil")
	}

	rows := make(map[string][]procSecurityAssociation)
	scanner := bufio.NewScanner(reader)
	// Conntrack rows are normally small, but permit long IPv6 / helper rows.
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		row, ok := parseProcSecurityAssociation(scanner.Text())
		if !ok {
			continue
		}
		key := procSAKeyForRow(row)
		if _, wanted := indices[key]; wanted {
			rows[key] = append(rows[key], row)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read procfs conntrack identities: %w", err)
	}

	for key, flowIndices := range indices {
		candidates := rows[key]
		if len(candidates) == 0 {
			return fmt.Errorf("no procfs ESP/AH identity row matches ctnetlink tuple %s", key)
		}
		used := make([]bool, len(candidates))
		for _, flowIndex := range flowIndices {
			flow := &flows[flowIndex]
			match := -1
			matches := 0
			for i := range candidates {
				if used[i] || !sameProcSACounters(*flow, candidates[i]) {
					continue
				}
				match, matches = i, matches+1
			}
			if matches != 1 {
				// A unique tuple group with a single procfs row can be safely
				// paired even if counters advanced between the two kernel reads.
				if len(flowIndices) == 1 && len(candidates) == 1 && !used[0] {
					match, matches = 0, 1
				} else {
					return fmt.Errorf("ambiguous procfs ESP/AH identity for tuple %s (matching rows=%d)", key, matches)
				}
			}
			used[match] = true
			flow.ExtraID = candidates[match].spi
		}
		for i, candidate := range candidates {
			if !used[i] {
				return fmt.Errorf("unmatched procfs ESP/AH row for tuple %s (SPI %q)", key, candidate.spi)
			}
		}
	}
	return nil
}

func isSecurityAssociationProtocol(protocol string) bool {
	return protocol == "esp" || protocol == "ah"
}

func parseProcSecurityAssociation(line string) (procSecurityAssociation, bool) {
	var row procSecurityAssociation
	// trafficchart-agg gets the protocol from split(substr(line, 1, 48), h, " "),
	// whose BusyBox-AWK whitespace handling matches awkFields. Its SPI comes
	// from /spi=[^ ]+/, however, which stops only at ASCII space: tabs and NBSP
	// remain part of that matched token. strings.Fields would split both.
	prefix := line
	if len(prefix) > 48 {
		prefix = prefix[:48]
	}
	header := awkFields(prefix)
	if len(header) < 3 || !isSecurityAssociationProtocol(strings.ToLower(header[2])) {
		return row, false
	}
	row.protocol = strings.ToLower(header[2])
	fields := awkFields(line)
	row.zone = "0"
	var src, dst []netip.Addr
	var packets, bytes []uint64
	for _, field := range fields[4:] {
		name, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch name {
		case "src", "dst":
			ip, err := netip.ParseAddr(value)
			if err != nil {
				return row, false
			}
			// /proc/net/nf_conntrack formats IPv6 tuples as full 128-bit
			// addresses. Preserve IPv4-mapped IPv6 here so the procfs ESP/AH
			// identity matches the ctnetlink tuple and the AWK v6full() key.
			if name == "src" {
				src = append(src, ip)
			} else {
				dst = append(dst, ip)
			}
		case "packets":
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return row, false
			}
			packets = append(packets, n)
		case "bytes":
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return row, false
			}
			bytes = append(bytes, n)
		case "zone":
			row.zone = value
		}
	}
	if len(src) < 2 || len(dst) < 2 {
		return row, false
	}
	row.spi = firstProcSASPI(line)
	row.src, row.replySrc = src[0], src[1]
	row.dst, row.replyDst = dst[0], dst[1]
	if len(packets) > 0 {
		row.packets[0] = packets[0]
	}
	if len(packets) > 1 {
		row.packets[1] = packets[1]
	}
	if len(bytes) > 0 {
		row.bytes[0] = bytes[0]
	}
	if len(bytes) > 1 {
		row.bytes[1] = bytes[1]
	}
	return row, true
}

// firstProcSASPI mirrors match(line, /spi=[^ ]+/) in trafficchart-agg.
// Unlike awkFields, the regular expression treats only ASCII space as a
// delimiter, so tabs and multibyte whitespace are retained inside the token.
func firstProcSASPI(line string) string {
	for offset := 0; offset < len(line); {
		rel := strings.Index(line[offset:], "spi=")
		if rel < 0 {
			return ""
		}
		start := offset + rel
		end := start + len("spi=")
		for end < len(line) && line[end] != ' ' {
			end++
		}
		if end > start+len("spi=") {
			return line[start:end]
		}
		offset = start + len("spi=")
	}
	return ""
}

func procSAKeyForFlow(flow Flow) string {
	zone := flow.Zone
	if zone == "" {
		zone = "0"
	}
	return strings.Join([]string{
		flow.Protocol, flow.Src.String(), flow.Dst.String(),
		flow.ReplySrc.String(), flow.ReplyDst.String(), zone,
	}, "|")
}

func procSAKeyForRow(row procSecurityAssociation) string {
	return strings.Join([]string{
		row.protocol, row.src.String(), row.dst.String(),
		row.replySrc.String(), row.replyDst.String(), row.zone,
	}, "|")
}

func sameProcSACounters(flow Flow, row procSecurityAssociation) bool {
	return flow.Bytes == row.bytes && flow.Packets == row.packets
}
