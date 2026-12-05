package traffic

import (
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
)

// discoverDHCPResolverAnnouncementValues mirrors the original startup
// diagnostic's UCI-show/AWK/sort pipeline. This intentionally does not parse
// or normalize IP addresses: the shell log reports every token matching its
// character expression, even when it is not a usable netip address.
func discoverDHCPResolverAnnouncementValues(sections []UCIConfigSection) []string {
	seen := make(map[string]bool)
	var values []string
	add := func(value string) {
		if !dhcpResolverAnnouncementToken(value) || seen[value] {
			return
		}
		seen[value] = true
		values = append(values, value)
	}

	for _, section := range sections {
		for _, value := range section.Options["dhcp_option"] {
			// The shell resets its option-code state for each whitespace-delimited
			// UCI value token, then accepts all later comma fields matching
			// /^[0-9A-Fa-f:.]+$/ once option 6 / dns-server was encountered.
			for _, token := range strings.FieldsFunc(value, dhcpResolverWhitespace) {
				on := false
				for _, part := range strings.Split(token, ",") {
					if part == "6" || part == "option:dns-server" || part == "dns-server" {
						on = true
						continue
					}
					if on && part != "0.0.0.0" {
						add(part)
					}
				}
			}
		}
		for _, value := range section.Options["dns"] {
			// odhcpd's plain `dns` list additionally requires a dot or colon.
			for _, token := range strings.FieldsFunc(value, dhcpResolverWhitespace) {
				if strings.ContainsAny(token, ".:") {
					add(token)
				}
			}
		}
	}

	// `sort -u` is bytewise under the OpenWrt C locale. Go's string ordering
	// uses the same bytewise ordering for these ASCII-only tokens.
	sort.Strings(values)
	return values
}

func dhcpResolverWhitespace(r rune) bool { return r == ' ' || r == '\t' }

func dhcpResolverAnnouncementToken(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
			(c >= 'A' && c <= 'F') || c == ':' || c == '.') {
			return false
		}
	}
	return true
}

// logDHCPResolverAnnouncement mirrors
// `logger -t trafficchart "DNS resolvers announced by DHCP: $_auto" 2>/dev/null`.
// Syslog is best-effort, and the final space is significant: the original
// command substitution retains the space emitted by `tr '\\n' ' '`.
func logDHCPResolverAnnouncement(values []string) {
	if len(values) == 0 {
		return
	}
	message := "DNS resolvers announced by DHCP: " + strings.Join(values, " ") + " "
	cmd := exec.Command("/bin/sh", "-c", `logger -t trafficchart "$1" 2>/dev/null`, "trafficchart-dhcp-resolvers-logger", message)
	cmd.Stdout = os.Stdout
	cmd.Stderr = io.Discard
	_ = cmd.Run()
}
