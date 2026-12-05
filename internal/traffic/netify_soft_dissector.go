package traffic

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

type netifySoftDissectorMatch struct {
	Rule netifySoftDissector
	Tag  string
}

type netifySoftDissectorContext struct {
	ApplicationTag        string
	ApplicationID         uint32
	ProtocolID            uint16
	ProtocolName          string
	LocalPort             uint16
	OtherPort             uint16
	SourcePort            uint16
	DestPort              uint16
	LocalIP               netip.Addr
	OtherIP               netip.Addr
	SourceIP              netip.Addr
	DestIP                netip.Addr
	LocalMAC              string
	OtherMAC              string
	SourceMAC             string
	DestMAC               string
	AddressGroups         *netifyAddressGroups
	Category              netifyCategoryMatch
	ApplicationCategory   netifyCategoryMatch
	ProtocolCategory      netifyCategoryMatch
	DomainCategory        netifyCategoryMatch
	SourceNetworkCategory netifyCategoryMatch
	DestNetworkCategory   netifyCategoryMatch
	LocalNetworkCategory  netifyCategoryMatch
	OtherNetworkCategory  netifyCategoryMatch
	Fwmark                uint32
	TLSJA4                string
	TLSVersion            uint16
	TLSCipher             uint16
	TLSCipherKnown        bool
	ECHVersion            uint16
	TLSSNI                string
	TLSALPN               string
	LocalOtherValid       bool
	IPNAT                 bool
	OtherType             string
	Origin                string
	TunnelType            string
	IPProtocol            uint8
	IPVersion             uint8
	Hostname              string
	DNSHostname           string
}

type netifySoftTokenKind uint8

const (
	softTokenEOF netifySoftTokenKind = iota
	softTokenIdentifier
	softTokenNumber
	softTokenString
	softTokenAddress
	softTokenOperator
	softTokenLeftParen
	softTokenRightParen
	softTokenSemicolon
)

type netifySoftToken struct {
	kind netifySoftTokenKind
	text string
}

type netifySoftParser struct {
	tokens []netifySoftToken
	pos    int
	ctx    netifySoftDissectorContext
}

func (ctx netifySoftDissectorContext) hasLocalOtherOrientation() bool {
	return ctx.LocalOtherValid || ctx.LocalIP.IsValid() || ctx.OtherIP.IsValid() ||
		ctx.LocalPort != 0 || ctx.OtherPort != 0 || ctx.LocalMAC != "" || ctx.OtherMAC != ""
}

func tokenizeNetifySoftExpression(expression string) ([]netifySoftToken, error) {
	tokens := make([]netifySoftToken, 0, len(expression)/3+1)
	for i := 0; i < len(expression); {
		c := expression[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '@' {
			start := i
			i++
			for i < len(expression) && isSoftGroupTagPart(expression[i]) {
				i++
			}
			if i == start+1 {
				return nil, fmt.Errorf("empty address-group tag at byte %d", start)
			}
			tokens = append(tokens, netifySoftToken{kind: softTokenIdentifier, text: expression[start:i]})
			continue
		}
		if address, end, ok := scanNetifySoftAddress(expression, i); ok {
			tokens = append(tokens, netifySoftToken{kind: softTokenAddress, text: address})
			i = end
			continue
		}
		if c == '\'' {
			start := i + 1
			i++
			for i < len(expression) && expression[i] != '\'' {
				i++
			}
			if i >= len(expression) {
				return nil, fmt.Errorf("unterminated string at byte %d", start-1)
			}
			tokens = append(tokens, netifySoftToken{kind: softTokenString, text: expression[start:i]})
			i++
			continue
		}
		if isSoftIdentifierStart(c) {
			start := i
			i++
			for i < len(expression) && isSoftIdentifierPart(expression[i]) {
				i++
			}
			word := expression[start:i]
			lower := strings.ToLower(word)
			if lower == "and" || lower == "or" {
				tokens = append(tokens, netifySoftToken{kind: softTokenOperator, text: lower})
			} else {
				tokens = append(tokens, netifySoftToken{kind: softTokenIdentifier, text: word})
			}
			continue
		}
		if c >= '0' && c <= '9' {
			start := i
			if c == '0' && i+1 < len(expression) && (expression[i+1] == 'x' || expression[i+1] == 'X') {
				i += 2
				digits := i
				for i < len(expression) && isSoftHexDigit(expression[i]) {
					i++
				}
				if i == digits {
					return nil, fmt.Errorf("invalid hexadecimal number at byte %d", start)
				}
			} else {
				for i < len(expression) && expression[i] >= '0' && expression[i] <= '9' {
					i++
				}
			}
			tokens = append(tokens, netifySoftToken{kind: softTokenNumber, text: expression[start:i]})
			continue
		}
		if i+1 < len(expression) {
			two := expression[i : i+2]
			switch two {
			case "==", "!=", ">=", "<=", "&&", "||":
				tokens = append(tokens, netifySoftToken{kind: softTokenOperator, text: two})
				i += 2
				continue
			}
		}
		switch c {
		case '!':
			tokens = append(tokens, netifySoftToken{kind: softTokenOperator, text: "!"})
		case '>', '<':
			tokens = append(tokens, netifySoftToken{kind: softTokenOperator, text: string(c)})
		case '(':
			tokens = append(tokens, netifySoftToken{kind: softTokenLeftParen, text: "("})
		case ')':
			tokens = append(tokens, netifySoftToken{kind: softTokenRightParen, text: ")"})
		case ';':
			tokens = append(tokens, netifySoftToken{kind: softTokenSemicolon, text: ";"})
		default:
			return nil, fmt.Errorf("unsupported character %q at byte %d", c, i)
		}
		i++
	}
	tokens = append(tokens, netifySoftToken{kind: softTokenEOF})
	return tokens, nil
}

func isSoftGroupTagPart(c byte) bool {
	return isSoftIdentifierStart(c) || c >= '0' && c <= '9' || c == '-' || c == '.'
}

// scanNetifySoftAddress recognizes unquoted IPv4, IPv6, CIDR, and MAC
// operands used by Netify flow expressions. It deliberately validates the
// complete token before classifying it so ordinary numeric operands remain
// numbers.
func scanNetifySoftAddress(expression string, start int) (string, int, bool) {
	c := expression[start]
	startsHex := c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
	startsCompressedIPv6 := c == ':' && start+1 < len(expression) && expression[start+1] == ':'
	if !startsHex && !startsCompressedIPv6 {
		return "", start, false
	}
	i := start
	for i < len(expression) {
		b := expression[i]
		if b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F' || b == '.' || b == ':' || b == '/' || b == '-' {
			i++
			continue
		}
		break
	}
	if i == start {
		return "", start, false
	}
	candidate := expression[start:i]
	if _, err := netip.ParseAddr(candidate); err == nil {
		return candidate, i, true
	}
	if prefix, err := netip.ParsePrefix(candidate); err == nil && prefix.IsValid() {
		return candidate, i, true
	}
	if mac, err := net.ParseMAC(candidate); err == nil && len(mac) == 6 {
		return candidate, i, true
	}
	return "", start, false
}

func isSoftIdentifierStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isSoftIdentifierPart(c byte) bool {
	return isSoftIdentifierStart(c) || c >= '0' && c <= '9'
}

func isSoftHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func evaluateNetifySoftDissectorExpression(expression string, ctx netifySoftDissectorContext) (bool, error) {
	tokens, err := tokenizeNetifySoftExpression(expression)
	if err != nil {
		return false, err
	}
	parser := netifySoftParser{tokens: tokens, ctx: ctx}
	result, err := parser.parseOr()
	if err != nil {
		return false, err
	}
	for parser.peek().kind == softTokenSemicolon {
		parser.next()
	}
	if parser.peek().kind != softTokenEOF {
		return false, fmt.Errorf("unexpected token %q", parser.peek().text)
	}
	return result, nil
}

func (p *netifySoftParser) peek() netifySoftToken {
	if p.pos >= len(p.tokens) {
		return netifySoftToken{kind: softTokenEOF}
	}
	return p.tokens[p.pos]
}

func (p *netifySoftParser) next() netifySoftToken {
	token := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return token
}

func (p *netifySoftParser) parseOr() (bool, error) {
	value, err := p.parseAnd()
	if err != nil {
		return false, err
	}
	for p.peek().kind == softTokenOperator && (p.peek().text == "||" || p.peek().text == "or") {
		p.next()
		right, parseErr := p.parseAnd()
		if parseErr != nil {
			return false, parseErr
		}
		value = value || right
	}
	return value, nil
}

func (p *netifySoftParser) parseAnd() (bool, error) {
	value, err := p.parseUnary()
	if err != nil {
		return false, err
	}
	for p.peek().kind == softTokenOperator && (p.peek().text == "&&" || p.peek().text == "and") {
		p.next()
		right, parseErr := p.parseUnary()
		if parseErr != nil {
			return false, parseErr
		}
		value = value && right
	}
	return value, nil
}

func (p *netifySoftParser) parseUnary() (bool, error) {
	if p.peek().kind == softTokenOperator && p.peek().text == "!" {
		p.next()
		value, err := p.parseUnary()
		return !value, err
	}
	if p.peek().kind == softTokenLeftParen {
		p.next()
		value, err := p.parseOr()
		if err != nil {
			return false, err
		}
		if p.peek().kind != softTokenRightParen {
			return false, fmt.Errorf("expected closing parenthesis")
		}
		p.next()
		return value, nil
	}
	return p.parsePredicate()
}

func (p *netifySoftParser) parsePredicate() (bool, error) {
	field := p.next()
	if field.kind != softTokenIdentifier {
		return false, fmt.Errorf("expected flow field, got %q", field.text)
	}
	if p.peek().kind != softTokenOperator || !isSoftComparison(p.peek().text) {
		return p.fieldPresent(field.text)
	}
	op := p.next().text
	value := p.next()
	if value.kind != softTokenString && value.kind != softTokenNumber && value.kind != softTokenIdentifier && value.kind != softTokenAddress {
		return false, fmt.Errorf("expected comparison value after %s", field.text)
	}
	return p.compare(field.text, op, value)
}

func isSoftComparison(op string) bool {
	switch op {
	case "==", "!=", ">=", "<=", ">", "<":
		return true
	default:
		return false
	}
}

func parseSoftNumber(raw string) (uint64, error) {
	// nd-flow-criteria.l parses decimal tokens with strtold (base 10) and
	// separately accepts a 0x-prefixed hexadecimal token. Leading zeroes are
	// therefore decimal, not C-style octal.
	if len(raw) > 2 && raw[0] == '0' && (raw[1] == 'x' || raw[1] == 'X') {
		return strconv.ParseUint(raw[2:], 16, 64)
	}
	return strconv.ParseUint(raw, 10, 64)
}

func (p *netifySoftParser) fieldPresent(field string) (bool, error) {
	switch strings.ToLower(field) {
	case "app", "application", "app_id", "application_id":
		return p.ctx.ApplicationID != 0, nil
	case "protocol", "proto", "protocol_id", "proto_id":
		return p.ctx.ProtocolID != 0, nil
	case "local_port":
		return p.ctx.hasLocalOtherOrientation() && p.ctx.LocalPort != 0, nil
	case "other_port":
		return p.ctx.hasLocalOtherOrientation() && p.ctx.OtherPort != 0, nil
	case "src_port", "source_port":
		return p.ctx.SourcePort != 0, nil
	case "dst_port", "dest_port", "destination_port":
		return p.ctx.DestPort != 0, nil
	case "local_ip":
		return p.ctx.hasLocalOtherOrientation() && p.ctx.LocalIP.IsValid(), nil
	case "other_ip":
		return p.ctx.hasLocalOtherOrientation() && p.ctx.OtherIP.IsValid(), nil
	case "src_ip", "source_ip":
		return p.ctx.SourceIP.IsValid(), nil
	case "dst_ip", "dest_ip", "destination_ip":
		return p.ctx.DestIP.IsValid(), nil
	case "local_mac":
		return p.ctx.hasLocalOtherOrientation() && p.ctx.LocalMAC != "", nil
	case "other_mac":
		return p.ctx.hasLocalOtherOrientation() && p.ctx.OtherMAC != "", nil
	case "src_mac", "source_mac":
		return p.ctx.SourceMAC != "", nil
	case "dst_mac", "dest_mac", "destination_mac":
		return p.ctx.DestMAC != "", nil
	case "ip":
		return p.ctx.SourceIP.IsValid() || p.ctx.DestIP.IsValid() || p.ctx.LocalIP.IsValid() || p.ctx.OtherIP.IsValid(), nil
	case "mac":
		return p.ctx.SourceMAC != "" || p.ctx.DestMAC != "" || p.ctx.LocalMAC != "" || p.ctx.OtherMAC != "", nil
	case "port":
		return p.ctx.SourcePort != 0 || p.ctx.DestPort != 0 || p.ctx.LocalPort != 0 || p.ctx.OtherPort != 0, nil
	case "ip_nat":
		return p.ctx.IPNAT, nil
	case "other_type":
		return p.ctx.OtherType != "" && p.ctx.OtherType != netifyOtherUnknown, nil
	case "origin":
		return p.ctx.Origin != "" && p.ctx.Origin != "unknown", nil
	case "tunnel_type":
		return p.ctx.TunnelType != "" && p.ctx.TunnelType != "none", nil
	case "ip_protocol":
		return p.ctx.IPProtocol != 0, nil
	case "ip_version":
		return p.ctx.IPVersion != 0, nil
	case "detected_hostname":
		return p.ctx.Hostname != "", nil
	case "dns_hostname":
		return p.ctx.DNSHostname != "", nil
	case "fwmark":
		return p.ctx.Fwmark != 0, nil
	case "tls_ja4":
		return p.ctx.TLSJA4 != "", nil
	case "tls_version", "ssl_version":
		return p.ctx.TLSVersion != 0, nil
	case "tls_cipher", "ssl_cipher":
		return p.ctx.TLSCipherKnown || p.ctx.TLSCipher != 0, nil
	case "ech_version":
		return p.ctx.ECHVersion != 0, nil
	case "tls_sni", "ssl_sni", "client_sni":
		return p.ctx.TLSSNI != "", nil
	case "tls_alpn", "ssl_alpn":
		return p.ctx.TLSALPN != "", nil
	case "category", "cat", "category_id", "cat_id":
		return p.ctx.Category.ID != 0 || p.ctx.Category.Tag != "", nil
	case "application_category", "app_category", "application_category_id", "app_category_id":
		return p.ctx.ApplicationCategory.ID != 0 || p.ctx.ApplicationCategory.Tag != "", nil
	case "protocol_category", "proto_category", "protocol_category_id", "proto_category_id":
		return p.ctx.ProtocolCategory.ID != 0 || p.ctx.ProtocolCategory.Tag != "", nil
	case "domain_category", "dom_category", "domain_category_id", "dom_category_id":
		return p.ctx.DomainCategory.ID != 0 || p.ctx.DomainCategory.Tag != "", nil
	case "network_category", "net_category", "network_category_id", "net_category_id":
		return p.ctx.SourceNetworkCategory.ID != 0 || p.ctx.SourceNetworkCategory.Tag != "" ||
			p.ctx.DestNetworkCategory.ID != 0 || p.ctx.DestNetworkCategory.Tag != "", nil
	case "src_network_category", "src_net_category", "src_network_category_id", "src_net_category_id":
		return p.ctx.SourceNetworkCategory.ID != 0 || p.ctx.SourceNetworkCategory.Tag != "", nil
	case "dst_network_category", "dst_net_category", "dst_network_category_id", "dst_net_category_id":
		return p.ctx.DestNetworkCategory.ID != 0 || p.ctx.DestNetworkCategory.Tag != "", nil
	case "local_network_category", "local_net_category", "local_network_category_id", "local_net_category_id":
		return p.ctx.hasLocalOtherOrientation() && (p.ctx.LocalNetworkCategory.ID != 0 || p.ctx.LocalNetworkCategory.Tag != ""), nil
	case "other_network_category", "other_net_category", "other_network_category_id", "other_net_category_id":
		return p.ctx.hasLocalOtherOrientation() && (p.ctx.OtherNetworkCategory.ID != 0 || p.ctx.OtherNetworkCategory.Tag != ""), nil
	default:
		return false, fmt.Errorf("unsupported Netify flow field %q", field)
	}
}

func (p *netifySoftParser) compare(field, op string, value netifySoftToken) (bool, error) {
	name := strings.ToLower(field)
	switch name {
	case "app", "application":
		if value.kind == softTokenNumber {
			n, err := parseSoftNumber(value.text)
			if err != nil {
				return false, err
			}
			return compareSoftUnsigned(uint64(p.ctx.ApplicationID), op, n), nil
		}
		if value.kind == softTokenIdentifier && (strings.EqualFold(value.text, "true") || strings.EqualFold(value.text, "false")) {
			want := strings.EqualFold(value.text, "true")
			return compareSoftBool(p.ctx.ApplicationID != 0, op, want)
		}
		if op != "==" && op != "!=" {
			return false, fmt.Errorf("operator %s is not valid for app names", op)
		}
		matched := matchNetifyApplicationName(p.ctx.ApplicationTag, value.text)
		if op == "!=" {
			matched = !matched
		}
		return matched, nil
	case "app_id", "application_id":
		n, err := softNumericValue(value)
		if err != nil {
			return false, err
		}
		return compareSoftUnsigned(uint64(p.ctx.ApplicationID), op, n), nil
	case "protocol", "proto":
		if value.kind == softTokenString {
			if op != "==" && op != "!=" {
				return false, fmt.Errorf("operator %s is not valid for protocol names", op)
			}
			matched := p.ctx.ProtocolName != "" && strings.EqualFold(p.ctx.ProtocolName, value.text)
			if op == "!=" {
				matched = !matched
			}
			return matched, nil
		}
		n, err := softNumericValue(value)
		if err != nil {
			return false, err
		}
		return compareSoftUnsigned(uint64(p.ctx.ProtocolID), op, n), nil
	case "local_ip", "other_ip", "src_ip", "source_ip", "dst_ip", "dest_ip", "destination_ip":
		if (name == "local_ip" || name == "other_ip") && !p.ctx.hasLocalOtherOrientation() {
			return false, nil
		}
		actual := p.softIPField(name)
		return p.compareIP(actual, op, value)
	case "local_mac", "other_mac", "src_mac", "source_mac", "dst_mac", "dest_mac", "destination_mac":
		if (name == "local_mac" || name == "other_mac") && !p.ctx.hasLocalOtherOrientation() {
			return false, nil
		}
		actual := p.softMACField(name)
		return p.compareMAC(actual, op, value)
	case "ip_nat":
		if op != "==" && op != "!=" {
			return false, fmt.Errorf("ip_nat only supports == and !=")
		}
		if value.kind != softTokenIdentifier || (!strings.EqualFold(value.text, "true") && !strings.EqualFold(value.text, "false")) {
			return false, fmt.Errorf("ip_nat requires true or false")
		}
		want := strings.EqualFold(value.text, "true")
		matched := p.ctx.IPNAT == want
		if op == "!=" {
			matched = !matched
		}
		return matched, nil
	case "other_type":
		if op != "==" && op != "!=" {
			return false, fmt.Errorf("other_type only supports == and !=")
		}
		if value.kind != softTokenIdentifier {
			return false, fmt.Errorf("other_type requires an other_* value")
		}
		want := strings.ToLower(value.text)
		want = strings.TrimPrefix(want, "other_")
		valid := map[string]bool{"unknown": true, "unsupported": true, "local": true, "multicast": true, "broadcast": true, "remote": true, "error": true}
		if !valid[want] {
			return false, fmt.Errorf("unknown other_type value %q", value.text)
		}
		matched := p.ctx.OtherType == want
		if op == "!=" {
			matched = !matched
		}
		return matched, nil
	case "origin":
		if op != "==" && op != "!=" {
			return false, fmt.Errorf("origin only supports == and !=")
		}
		if value.kind != softTokenIdentifier {
			return false, fmt.Errorf("origin requires an origin_* value")
		}
		want := strings.TrimPrefix(strings.ToLower(value.text), "origin_")
		if want != "local" && want != "other" && want != "unknown" {
			return false, fmt.Errorf("unknown origin value %q", value.text)
		}
		matched := p.ctx.Origin == want
		if op == "!=" {
			matched = !matched
		}
		return matched, nil
	case "tunnel_type":
		if op != "==" && op != "!=" {
			return false, fmt.Errorf("tunnel_type only supports == and !=")
		}
		if value.kind != softTokenIdentifier {
			return false, fmt.Errorf("tunnel_type requires tunnel_none or tunnel_gtp")
		}
		want := strings.TrimPrefix(strings.ToLower(value.text), "tunnel_")
		if want != "none" && want != "gtp" {
			return false, fmt.Errorf("unknown tunnel_type value %q", value.text)
		}
		actual := strings.ToLower(p.ctx.TunnelType)
		if actual == "" {
			actual = "none"
		}
		matched := actual == want
		if op == "!=" {
			matched = !matched
		}
		return matched, nil
	case "ip":
		leftIP, rightIP := p.ctx.SourceIP, p.ctx.DestIP
		if p.ctx.hasLocalOtherOrientation() {
			leftIP, rightIP = p.ctx.LocalIP, p.ctx.OtherIP
		}
		a, err := p.compareIP(leftIP, op, value)
		if err != nil {
			return false, err
		}
		b, err := p.compareIP(rightIP, op, value)
		if err != nil {
			return false, err
		}
		if op == "!=" {
			return a && b, nil
		}
		return a || b, nil
	case "mac":
		leftMAC, rightMAC := p.ctx.SourceMAC, p.ctx.DestMAC
		if p.ctx.hasLocalOtherOrientation() {
			leftMAC, rightMAC = p.ctx.LocalMAC, p.ctx.OtherMAC
		}
		a, err := p.compareMAC(leftMAC, op, value)
		if err != nil {
			return false, err
		}
		b, err := p.compareMAC(rightMAC, op, value)
		if err != nil {
			return false, err
		}
		if op == "!=" {
			return a && b, nil
		}
		return a || b, nil
	case "port":
		leftPort, rightPort := p.ctx.SourcePort, p.ctx.DestPort
		if p.ctx.hasLocalOtherOrientation() {
			leftPort, rightPort = p.ctx.LocalPort, p.ctx.OtherPort
		}
		n, err := softNumericValue(value)
		if err != nil {
			return false, err
		}
		a := compareSoftUnsigned(uint64(leftPort), op, n)
		b := compareSoftUnsigned(uint64(rightPort), op, n)
		if op == "!=" {
			return a && b, nil
		}
		return a || b, nil
	case "local_port", "other_port":
		if !p.ctx.hasLocalOtherOrientation() {
			return false, nil
		}
		var actual uint64
		if name == "local_port" {
			actual = uint64(p.ctx.LocalPort)
		} else {
			actual = uint64(p.ctx.OtherPort)
		}
		n, err := softNumericValue(value)
		if err != nil {
			return false, err
		}
		return compareSoftUnsigned(actual, op, n), nil
	case "protocol_id", "proto_id", "src_port", "source_port", "dst_port", "dest_port", "destination_port", "ip_protocol", "ip_version":
		n, err := softNumericValue(value)
		if err != nil {
			return false, err
		}
		var actual uint64
		switch name {
		case "protocol", "proto", "protocol_id", "proto_id":
			actual = uint64(p.ctx.ProtocolID)
		case "local_port":
			actual = uint64(p.ctx.LocalPort)
		case "other_port":
			actual = uint64(p.ctx.OtherPort)
		case "src_port", "source_port":
			actual = uint64(p.ctx.SourcePort)
		case "dst_port", "dest_port", "destination_port":
			actual = uint64(p.ctx.DestPort)
		case "ip_protocol":
			actual = uint64(p.ctx.IPProtocol)
		case "ip_version":
			actual = uint64(p.ctx.IPVersion)
		}
		return compareSoftUnsigned(actual, op, n), nil
	case "detected_hostname":
		return compareNetifyHostname(p.ctx.Hostname, field, op, value)
	case "dns_hostname":
		return compareNetifyHostname(p.ctx.DNSHostname, field, op, value)
	case "fwmark":
		n, err := softNumericValue(value)
		if err != nil {
			return false, err
		}
		return compareSoftUnsigned(uint64(p.ctx.Fwmark), op, n), nil
	case "tls_ja4":
		return compareNetifyTLSJA4(p.ctx.TLSJA4, field, op, value)
	case "tls_version", "ssl_version":
		return compareNetifyTLSVersion(p.ctx.TLSVersion, field, op, value)
	case "tls_cipher", "ssl_cipher":
		return compareNetifyTLSCipher(p.ctx.TLSCipher, p.ctx.TLSCipherKnown, field, op, value)
	case "ech_version":
		return compareNetifyECHVersion(p.ctx.ECHVersion, field, op, value)
	case "tls_sni", "ssl_sni", "client_sni":
		return compareNetifyHostname(p.ctx.TLSSNI, field, op, value)
	case "tls_alpn", "ssl_alpn":
		return compareNetifyTLSJA4(p.ctx.TLSALPN, field, op, value)
	case "category", "cat", "application_category", "app_category", "domain_category", "dom_category",
		"protocol_category", "proto_category",
		"network_category", "net_category", "src_network_category", "src_net_category",
		"dst_network_category", "dst_net_category", "local_network_category", "local_net_category",
		"other_network_category", "other_net_category":
		if value.kind != softTokenString || (op != "==" && op != "!=") {
			return false, fmt.Errorf("%s requires a quoted category tag and == or !=", field)
		}
		if (name == "local_network_category" || name == "local_net_category" ||
			name == "other_network_category" || name == "other_net_category") && !p.ctx.hasLocalOtherOrientation() {
			return false, nil
		}
		if op == "!=" && (name == "category" || name == "cat") {
			return categoryNotEqualMatches(p.ctx, value.text)
		}
		matches, err := categoryMatchesForField(p.ctx, name, value.text)
		if err != nil {
			return false, err
		}
		if op == "!=" {
			matches = !matches
		}
		return matches, nil
	case "category_id", "cat_id", "application_category_id", "app_category_id",
		"protocol_category_id", "proto_category_id", "domain_category_id", "dom_category_id",
		"network_category_id", "net_category_id", "src_network_category_id", "src_net_category_id",
		"dst_network_category_id", "dst_net_category_id", "local_network_category_id", "local_net_category_id",
		"other_network_category_id", "other_net_category_id":
		if (name == "local_network_category_id" || name == "local_net_category_id" ||
			name == "other_network_category_id" || name == "other_net_category_id") && !p.ctx.hasLocalOtherOrientation() {
			return false, nil
		}
		n, err := softNumericValue(value)
		if err != nil {
			return false, err
		}
		actuals := categoryIDsForField(p.ctx, name)
		matched := false
		for _, actual := range actuals {
			if compareSoftUnsigned(uint64(actual), op, n) {
				matched = true
				break
			}
		}
		if op == "!=" && len(actuals) > 1 {
			matched = true
			for _, actual := range actuals {
				if uint64(actual) == n {
					matched = false
					break
				}
			}
		}
		return matched, nil
	default:
		return false, fmt.Errorf("unsupported Netify flow field %q", field)
	}
}

func compareNetifyHostname(actual, field, op string, value netifySoftToken) (bool, error) {
	if (value.kind != softTokenString && value.kind != softTokenIdentifier) || (op != "==" && op != "!=") {
		return false, fmt.Errorf("%s requires a hostname and == or !=", field)
	}
	if strings.HasPrefix(strings.ToLower(value.text), "rx:") {
		if op == "!=" {
			return true, nil
		}
		pattern := value.text[strings.IndexByte(value.text, ':')+1:]
		re, err := regexp.Compile("(?i)" + pattern)
		if err != nil {
			return false, err
		}
		return actual != "" && re.MatchString(actual), nil
	}
	matched := actual != "" && strings.EqualFold(actual, value.text)
	if op == "!=" {
		matched = !matched
	}
	return matched, nil
}

func compareNetifyTLSJA4(actual, field, op string, value netifySoftToken) (bool, error) {
	if (value.kind != softTokenString && value.kind != softTokenIdentifier) || (op != "==" && op != "!=") {
		return false, fmt.Errorf("%s requires a JA4 value and == or !=", field)
	}
	matched := false
	if strings.HasPrefix(strings.ToLower(value.text), "rx:") {
		pattern := value.text[strings.IndexByte(value.text, ':')+1:]
		re, err := regexp.Compile("(?i)" + pattern)
		if err != nil {
			return false, err
		}
		matched = actual != "" && re.MatchString(actual)
	} else {
		matched = actual != "" && strings.EqualFold(actual, value.text)
	}
	if op == "!=" {
		matched = !matched
	}
	return matched, nil
}

func netifyTLSVersionString(version uint16) string {
	switch version {
	case 0x0304:
		return "TLSv1.3"
	case 0x0303:
		return "TLSv1.2"
	case 0x0302:
		return "TLSv1.1"
	case 0x0301:
		return "TLSv1.0"
	case 0x0300:
		return "SSLv3"
	case 0:
		return ""
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}

func parseNetifyTLSVersionString(raw string) (uint16, bool) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	norm = strings.ReplaceAll(norm, " ", "")
	norm = strings.ReplaceAll(norm, "_", "")
	norm = strings.ReplaceAll(norm, "-", "")
	switch norm {
	case "tlsv1.3", "tls1.3", "tlsv13", "tls13", "1.3":
		return 0x0304, true
	case "tlsv1.2", "tls1.2", "tlsv12", "tls12", "1.2":
		return 0x0303, true
	case "tlsv1.1", "tls1.1", "tlsv11", "tls11", "1.1":
		return 0x0302, true
	case "tlsv1.0", "tls1.0", "tlsv1", "tls1", "1.0":
		return 0x0301, true
	case "sslv3", "ssl3.0", "ssl3", "3.0":
		return 0x0300, true
	}
	if strings.HasPrefix(norm, "0x") {
		v, err := strconv.ParseUint(norm[2:], 16, 16)
		return uint16(v), err == nil
	}
	return 0, false
}

func compareNetifyTLSVersion(actual uint16, field, op string, value netifySoftToken) (bool, error) {
	if value.kind == softTokenNumber {
		n, err := softNumericValue(value)
		if err != nil {
			return false, err
		}
		if actual == 0 {
			return op == "!=", nil
		}
		return compareSoftUnsigned(uint64(actual), op, n), nil
	}
	if (value.kind != softTokenString && value.kind != softTokenIdentifier) || (op != "==" && op != "!=") {
		return false, fmt.Errorf("%s requires a TLS version and valid operator", field)
	}
	actualText := netifyTLSVersionString(actual)
	if strings.HasPrefix(strings.ToLower(value.text), "rx:") {
		pattern := value.text[strings.IndexByte(value.text, ':')+1:]
		re, err := regexp.Compile("(?i)" + pattern)
		if err != nil {
			return false, err
		}
		matched := actualText != "" && re.MatchString(actualText)
		if op == "!=" {
			matched = !matched
		}
		return matched, nil
	}
	want, ok := parseNetifyTLSVersionString(value.text)
	if !ok {
		return false, fmt.Errorf("invalid TLS version %q", value.text)
	}
	matched := actual != 0 && actual == want
	if op == "!=" {
		matched = !matched
	}
	return matched, nil
}

var netifyTLSCipherNames = map[uint16]string{
	0x1301: "TLS_AES_128_GCM_SHA256",
	0x1302: "TLS_AES_256_GCM_SHA384",
	0x1303: "TLS_CHACHA20_POLY1305_SHA256",
	0x1304: "TLS_AES_128_CCM_SHA256",
	0x1305: "TLS_AES_128_CCM_8_SHA256",
	0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
	0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
	0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
	0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
	0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
	0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
	0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
	0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
	0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
	0x0005: "TLS_RSA_WITH_RC4_128_SHA",
	0x0004: "TLS_RSA_WITH_RC4_128_MD5",
}

func netifyTLSCipherName(cipher uint16) string {
	if name, ok := netifyTLSCipherNames[cipher]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", cipher)
}

func parseNetifyTLSCipherString(raw string) (uint16, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false
	}
	upper := strings.ToUpper(trimmed)
	for code, name := range netifyTLSCipherNames {
		if name == upper {
			return code, true
		}
	}
	hexStr := strings.TrimPrefix(strings.ToLower(trimmed), "0x")
	if len(hexStr) > 0 && len(hexStr) <= 4 && isSoftHexString(hexStr) {
		v, err := strconv.ParseUint(hexStr, 16, 16)
		return uint16(v), err == nil
	}
	return 0, false
}

func isSoftHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isSoftHexDigit(s[i]) {
			return false
		}
	}
	return s != ""
}

func compareNetifyTLSCipher(actual uint16, known bool, field, op string, value netifySoftToken) (bool, error) {
	available := known || actual != 0
	if value.kind == softTokenNumber {
		n, err := softNumericValue(value)
		if err != nil {
			return false, err
		}
		if !available {
			return op == "!=", nil
		}
		return compareSoftUnsigned(uint64(actual), op, n), nil
	}
	if (value.kind != softTokenString && value.kind != softTokenIdentifier) || (op != "==" && op != "!=") {
		return false, fmt.Errorf("%s requires a TLS cipher and valid operator", field)
	}
	if strings.HasPrefix(strings.ToLower(value.text), "rx:") {
		pattern := value.text[strings.IndexByte(value.text, ':')+1:]
		re, err := regexp.Compile("(?i)" + pattern)
		if err != nil {
			return false, err
		}
		matched := available && re.MatchString(netifyTLSCipherName(actual))
		if op == "!=" {
			matched = !matched
		}
		return matched, nil
	}
	want, ok := parseNetifyTLSCipherString(value.text)
	matched := false
	if ok {
		matched = available && actual == want
	} else if available {
		matched = strings.EqualFold(netifyTLSCipherName(actual), value.text)
	}
	if op == "!=" {
		matched = !matched
	}
	return matched, nil
}

func compareNetifyECHVersion(actual uint16, field, op string, value netifySoftToken) (bool, error) {
	if value.kind == softTokenNumber {
		n, err := softNumericValue(value)
		if err != nil {
			return false, err
		}
		if actual == 0 {
			return op == "!=", nil
		}
		return compareSoftUnsigned(uint64(actual), op, n), nil
	}
	if (value.kind != softTokenString && value.kind != softTokenIdentifier) || (op != "==" && op != "!=") {
		return false, fmt.Errorf("%s requires an ECH version and valid operator", field)
	}
	actualText := ""
	if actual != 0 {
		actualText = fmt.Sprintf("0x%04x", actual)
	}
	if strings.HasPrefix(strings.ToLower(value.text), "rx:") {
		pattern := value.text[strings.IndexByte(value.text, ':')+1:]
		re, err := regexp.Compile("(?i)" + pattern)
		if err != nil {
			return false, err
		}
		matched := actualText != "" && re.MatchString(actualText)
		if op == "!=" {
			matched = !matched
		}
		return matched, nil
	}
	norm := strings.ToLower(strings.TrimSpace(value.text))
	var want uint16
	var ok bool
	switch norm {
	case "draft-13", "ech", "tls-ech":
		want, ok = 0xfe0d, true
	default:
		hexStr := strings.TrimPrefix(norm, "0x")
		if len(hexStr) > 0 && len(hexStr) <= 4 && isSoftHexString(hexStr) {
			v, err := strconv.ParseUint(hexStr, 16, 16)
			want, ok = uint16(v), err == nil
		}
	}
	matched := ok && actual != 0 && actual == want
	if op == "!=" {
		matched = !matched
	}
	return matched, nil
}

func categoryMatchesForField(ctx netifySoftDissectorContext, name, expected string) (bool, error) {
	match := func(value netifyCategoryMatch) (bool, error) {
		if value.Tag == "" {
			return false, nil
		}
		if strings.HasPrefix(strings.ToLower(expected), "rx:") {
			pattern := expected[strings.IndexByte(expected, ':')+1:]
			re, err := regexp.Compile("(?i)" + pattern)
			if err != nil {
				return false, fmt.Errorf("invalid category regular expression %q: %w", expected, err)
			}
			return re.MatchString(value.Tag), nil
		}
		return strings.EqualFold(value.Tag, expected), nil
	}
	switch name {
	case "category", "cat":
		application, err := match(ctx.ApplicationCategory)
		if err != nil || application {
			return application, err
		}
		return match(ctx.DomainCategory)
	case "application_category", "app_category":
		return match(ctx.ApplicationCategory)
	case "protocol_category", "proto_category":
		return match(ctx.ProtocolCategory)
	case "domain_category", "dom_category":
		return match(ctx.DomainCategory)
	case "network_category", "net_category":
		source, err := match(ctx.SourceNetworkCategory)
		if err != nil || source {
			return source, err
		}
		return match(ctx.DestNetworkCategory)
	case "src_network_category", "src_net_category":
		return match(ctx.SourceNetworkCategory)
	case "dst_network_category", "dst_net_category":
		return match(ctx.DestNetworkCategory)
	case "local_network_category", "local_net_category":
		return match(ctx.LocalNetworkCategory)
	case "other_network_category", "other_net_category":
		return match(ctx.OtherNetworkCategory)
	default:
		return false, nil
	}
}

func categoryIDsForField(ctx netifySoftDissectorContext, name string) []uint32 {
	one := func(value netifyCategoryMatch) []uint32 {
		if value.ID == 0 {
			return []uint32{0}
		}
		return []uint32{value.ID}
	}
	switch name {
	case "category_id", "cat_id":
		return one(ctx.Category)
	case "application_category_id", "app_category_id":
		return one(ctx.ApplicationCategory)
	case "protocol_category_id", "proto_category_id":
		return one(ctx.ProtocolCategory)
	case "domain_category_id", "dom_category_id":
		return one(ctx.DomainCategory)
	case "network_category_id", "net_category_id":
		return []uint32{ctx.SourceNetworkCategory.ID, ctx.DestNetworkCategory.ID}
	case "src_network_category_id", "src_net_category_id":
		return one(ctx.SourceNetworkCategory)
	case "dst_network_category_id", "dst_net_category_id":
		return one(ctx.DestNetworkCategory)
	case "local_network_category_id", "local_net_category_id":
		if !ctx.hasLocalOtherOrientation() {
			return []uint32{0}
		}
		return one(ctx.LocalNetworkCategory)
	case "other_network_category_id", "other_net_category_id":
		if !ctx.hasLocalOtherOrientation() {
			return []uint32{0}
		}
		return one(ctx.OtherNetworkCategory)
	default:
		return []uint32{0}
	}
}

func categoryNotEqualMatches(ctx netifySoftDissectorContext, expected string) (bool, error) {
	applicationMatches, err := categoryMatchesForField(ctx, "application_category", expected)
	if err != nil {
		return false, err
	}
	domainMatches, err := categoryMatchesForField(ctx, "domain_category", expected)
	if err != nil {
		return false, err
	}
	return !applicationMatches || !domainMatches, nil
}

func (p *netifySoftParser) softIPField(name string) netip.Addr {
	switch name {
	case "local_ip":
		return p.ctx.LocalIP
	case "other_ip":
		return p.ctx.OtherIP
	case "src_ip", "source_ip":
		return p.ctx.SourceIP
	case "dst_ip", "dest_ip", "destination_ip":
		return p.ctx.DestIP
	default:
		return netip.Addr{}
	}
}

func (p *netifySoftParser) softMACField(name string) string {
	switch name {
	case "local_mac":
		return p.ctx.LocalMAC
	case "other_mac":
		return p.ctx.OtherMAC
	case "src_mac", "source_mac":
		return p.ctx.SourceMAC
	case "dst_mac", "dest_mac", "destination_mac":
		return p.ctx.DestMAC
	default:
		return ""
	}
}

func (p *netifySoftParser) compareIP(actual netip.Addr, op string, value netifySoftToken) (bool, error) {
	if op != "==" && op != "!=" {
		return false, fmt.Errorf("operator %s is not valid for IP addresses", op)
	}
	matched := false
	if strings.HasPrefix(value.text, "@") {
		if p.ctx.AddressGroups == nil {
			return false, fmt.Errorf("address group %q is not available", value.text)
		}
		matched = actual.IsValid() && p.ctx.AddressGroups.ContainsIP(strings.TrimPrefix(value.text, "@"), actual)
	} else {
		if value.kind != softTokenAddress && value.kind != softTokenString {
			return false, fmt.Errorf("expected IP address, CIDR, or address-group tag, got %q", value.text)
		}
		prefix, err := parseSoftIPPrefix(value.text)
		if err != nil {
			return false, fmt.Errorf("invalid IP operand %q: %w", value.text, err)
		}
		matched = actual.IsValid() && softPrefixContains(prefix, actual)
	}
	if op == "!=" {
		matched = !matched
	}
	return matched, nil
}

func (p *netifySoftParser) compareMAC(actual string, op string, value netifySoftToken) (bool, error) {
	if op != "==" && op != "!=" {
		return false, fmt.Errorf("operator %s is not valid for MAC addresses", op)
	}
	matched := false
	if strings.HasPrefix(value.text, "@") {
		if p.ctx.AddressGroups == nil {
			return false, fmt.Errorf("address group %q is not available", value.text)
		}
		matched = actual != "" && p.ctx.AddressGroups.ContainsMAC(strings.TrimPrefix(value.text, "@"), actual)
	} else {
		if value.kind != softTokenAddress && value.kind != softTokenString {
			return false, fmt.Errorf("expected MAC address or address-group tag, got %q", value.text)
		}
		want, err := normalizeSoftMAC(value.text)
		if err != nil {
			return false, err
		}
		got := ""
		if actual != "" {
			got, _ = normalizeSoftMAC(actual)
		}
		matched = got != "" && got == want
	}
	if op == "!=" {
		matched = !matched
	}
	return matched, nil
}

func parseSoftIPPrefix(raw string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		return normalizeSoftPrefix(prefix), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func normalizeSoftPrefix(prefix netip.Prefix) netip.Prefix {
	addr := prefix.Addr()
	if addr.Is4In6() && prefix.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96).Masked()
	}
	return prefix.Masked()
}

func softPrefixContains(prefix netip.Prefix, addr netip.Addr) bool {
	if !prefix.IsValid() || !addr.IsValid() {
		return false
	}
	if prefix.Addr().Is4() && addr.Is4In6() {
		addr = addr.Unmap()
	}
	return prefix.Contains(addr)
}

func normalizeSoftMAC(raw string) (string, error) {
	mac, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(mac) != 6 {
		if err == nil {
			err = fmt.Errorf("expected a 48-bit MAC address")
		}
		return "", fmt.Errorf("invalid MAC address %q: %w", raw, err)
	}
	return strings.ToLower(mac.String()), nil
}

func softNumericValue(value netifySoftToken) (uint64, error) {
	if value.kind == softTokenNumber {
		return parseSoftNumber(value.text)
	}
	if value.kind == softTokenIdentifier && (strings.EqualFold(value.text, "true") || strings.EqualFold(value.text, "false")) {
		if strings.EqualFold(value.text, "true") {
			return 1, nil
		}
		return 0, nil
	}
	return 0, fmt.Errorf("expected numeric value, got %q", value.text)
}

func compareSoftUnsigned(actual uint64, op string, expected uint64) bool {
	switch op {
	case "==":
		return actual == expected
	case "!=":
		return actual != expected
	case ">=":
		return actual >= expected
	case "<=":
		return actual <= expected
	case ">":
		return actual > expected
	case "<":
		return actual < expected
	default:
		return false
	}
}

func compareSoftBool(actual bool, op string, expected bool) (bool, error) {
	switch op {
	case "==":
		return actual == expected, nil
	case "!=":
		return actual != expected, nil
	default:
		return false, fmt.Errorf("operator %s is not valid for boolean values", op)
	}
}

func matchNetifyApplicationName(actual, expected string) bool {
	if actual == "" {
		return false
	}
	if strings.EqualFold(actual, expected) {
		return true
	}
	if dot := strings.IndexByte(actual, '.'); dot >= 0 {
		return strings.EqualFold(actual[dot+1:], expected)
	}
	return false
}

// netifySoftDissectorContext builds the endpoint-oriented fields consumed by
// Netify's expression parser. The legacy parser calls a flow "local" only
// after ndFlow has resolved one endpoint as the local side; the Go conntrack
// view mirrors that from the configured LAN prefixes. Source/destination
// expressions remain usable when the local/other orientation is ambiguous;
// local/other fields are left unavailable in those cases.
func (a *Aggregator) netifySoftDissectorContext(f Flow, appTag, host string, applicationID uint32, protocolID uint16, tunnelTypes ...string) (netifySoftDissectorContext, bool) {
	if a == nil || !f.Src.IsValid() || !f.Dst.IsValid() {
		return netifySoftDissectorContext{}, false
	}
	srcLocal := a.isLAN(f.Src)
	dstLocal := a.isLAN(f.Dst)
	addressGroups, categories := a.netifyConfigurationSnapshot()
	srcMAC, dstMAC := f.SrcMAC, f.DstMAC
	if srcMAC == "" {
		srcMAC = a.macOf(hostIdentityAddrKey(f.Src))
		if srcMAC == "" {
			srcMAC = a.captureMACForFlow(f.Src, f.VLANID, f.HasVLANID)
		}
	}
	if dstMAC == "" {
		dstMAC = a.macOf(hostIdentityAddrKey(f.Dst))
		if dstMAC == "" {
			dstMAC = a.captureMACForFlow(f.Dst, f.VLANID, f.HasVLANID)
		}
	}
	ctx := netifySoftDissectorContext{
		ApplicationTag:  appTag,
		ApplicationID:   applicationID,
		ProtocolID:      protocolID,
		SourceIP:        f.Src,
		DestIP:          f.Dst,
		SourcePort:      f.SrcPort,
		DestPort:        f.DstPort,
		SourceMAC:       srcMAC,
		DestMAC:         dstMAC,
		LocalIP:         f.Src,
		OtherIP:         f.Dst,
		LocalMAC:        srcMAC,
		OtherMAC:        dstMAC,
		LocalOtherValid: srcLocal != dstLocal,
		IPNAT:           a.netifyFlowIPNAT(f),
		OtherType:       a.netifyOtherType(f.Src, f.Dst),
		Origin:          a.netifyFlowOrigin(f.Src, f.Dst),
		TunnelType:      "none",
		LocalPort:       f.SrcPort,
		OtherPort:       f.DstPort,
		Hostname:        host,
		Fwmark:          f.Fwmark,
		AddressGroups:   addressGroups,
	}
	if len(tunnelTypes) != 0 && tunnelTypes[0] != "" {
		ctx.TunnelType = strings.ToLower(tunnelTypes[0])
	}
	if dstLocal {
		ctx.LocalPort, ctx.OtherPort = f.DstPort, f.SrcPort
		ctx.LocalIP, ctx.OtherIP = f.Dst, f.Src
		ctx.LocalMAC, ctx.OtherMAC = dstMAC, srcMAC
	} else if !srcLocal {
		ctx.LocalIP, ctx.OtherIP = netip.Addr{}, netip.Addr{}
		ctx.LocalMAC, ctx.OtherMAC = "", ""
		ctx.LocalPort, ctx.OtherPort = 0, 0
	}
	switch strings.ToLower(f.Protocol) {
	case "tcp":
		ctx.IPProtocol = 6
	case "udp":
		ctx.IPProtocol = 17
	case "icmp":
		ctx.IPProtocol = 1
	case "icmpv6", "icmp6":
		ctx.IPProtocol = 58
	case "sctp":
		ctx.IPProtocol = 132
	}
	ip := f.Src
	if !ip.IsValid() {
		ip = f.Dst
	}
	if ip.IsValid() {
		if ip.Is4() || ip.Is4In6() {
			ctx.IPVersion = 4
		} else if ip.Is6() {
			ctx.IPVersion = 6
		}
	}
	if categories != nil {
		ctx.ApplicationCategory = categories.MatchApplication(applicationID)
		ctx.ProtocolCategory = categories.MatchProtocol(uint32(protocolID))
		ctx.DomainCategory = categories.MatchDomain(host)
		ctx.Category = ctx.ApplicationCategory
		if ctx.Category.ID == 0 && ctx.Category.Tag == "" {
			ctx.Category = ctx.DomainCategory
		}
		ctx.SourceNetworkCategory = categories.MatchNetwork(f.Src)
		ctx.DestNetworkCategory = categories.MatchNetwork(f.Dst)
		if srcLocal != dstLocal {
			if dstLocal {
				ctx.LocalNetworkCategory, ctx.OtherNetworkCategory = ctx.DestNetworkCategory, ctx.SourceNetworkCategory
			} else {
				ctx.LocalNetworkCategory, ctx.OtherNetworkCategory = ctx.SourceNetworkCategory, ctx.DestNetworkCategory
			}
		}
	}
	if info, ok := netifyProtocolInfoByID(protocolID); ok {
		ctx.ProtocolName = info.Name
	}
	return ctx, true
}

func (store *netifyApplicationSignatureStore) appID(tag string) uint32 {
	if store == nil || tag == "" {
		return netifyUnknownApplicationID
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	if store.db == nil {
		return netifyUnknownApplicationID
	}
	if id, ok := store.db.LookupTag(tag); ok {
		return id
	}
	if !strings.HasPrefix(tag, "netify.") {
		if id, ok := store.db.LookupTag("netify." + tag); ok {
			return id
		}
	}
	return netifyUnknownApplicationID
}

func (store *netifyApplicationSignatureStore) matchSoftDissector(ctx netifySoftDissectorContext) (netifySoftDissectorMatch, bool) {
	if store == nil {
		return netifySoftDissectorMatch{}, false
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	if store.db == nil {
		return netifySoftDissectorMatch{}, false
	}
	for _, rule := range store.db.soft {
		matched, err := evaluateNetifySoftDissectorExpression(rule.Expression, ctx)
		if err != nil || !matched {
			continue
		}
		match := netifySoftDissectorMatch{Rule: rule}
		if rule.ApplicationID > 0 {
			match.Tag = store.db.appsByID[uint32(rule.ApplicationID)]
		}
		return match, true
	}
	return netifySoftDissectorMatch{}, false
}

// netifySoftApplicationID resolves a clean Traffic Chart app label back to
// the Netify ID/tag used by application-id and application-name expressions.
func (store *netifyApplicationSignatureStore) applicationTagForLabel(app string) string {
	app = strings.TrimSpace(app)
	if store == nil || app == "" || app == "Unknown" {
		return ""
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	if store.db == nil {
		return ""
	}
	if _, ok := store.db.LookupTag(app); ok {
		return app
	}
	if !strings.HasPrefix(app, "netify.") {
		candidate := "netify." + app
		if _, ok := store.db.LookupTag(candidate); ok {
			return candidate
		}
	}
	return ""
}

func netifySoftApplicationID(store *netifyApplicationSignatureStore, app string) uint32 {
	tag := store.applicationTagForLabel(app)
	if tag != "" {
		return store.appID(tag)
	}
	if metadata, ok := netifyApplicationMetadataForLabel(app); ok {
		return metadata.ID
	}
	return 0
}

// netifySoftSetProtocol returns the Netify protocol ID and master protocol ID
// for a soft-dissector override. The current native protocol table already
// carries parent relationships for the protocols detected by Go's native DPI
// engine; unlisted Netify protocol IDs remain self-mastered until their full
// name/parent registry is ported.
func netifySoftSetProtocol(id int32) (uint16, uint16) {
	if id <= 0 || id > 0xffff {
		return 0, 0
	}
	protocolID := uint16(id)
	if info, ok := netifyProtocolInfoByID(protocolID); ok {
		return protocolID, uint16(info.MasterID)
	}
	return protocolID, protocolID
}

// netifySoftProtocolDisplayName covers the Netify protocol IDs beyond the
// native DPI table (including Agent v4/v5 protocol catalog entries).
func netifySoftProtocolDisplayName(id uint16) string {
	if info, ok := netifyProtocolInfoByID(id); ok {
		return info.Name
	}
	if name, ok := netifyCatalogProtocolNames[id]; ok {
		return name
	}
	return ""
}

var netifyCatalogProtocolNames = map[uint16]string{
	// Names and IDs follow Netify's published protocol catalog. This fallback
	// intentionally contains only catalog entries not yet represented by the
	// native Go DPI registry above. Unknown, free and retired IDs stay unlabeled.
	22:  "DIRECT_DOWNLOAD_LINK",
	24:  "APPLEJUICE",
	25:  "DIRECTCONNECT",
	28:  "VMWARE",
	30:  "FACEBOOK_ZERO",
	31:  "UBNTAC2",
	32:  "KONTIKI",
	33:  "OPENFT",
	34:  "FASTTRACK",
	38:  "TEAMS_CALL",
	39:  "SIGNAL_CALL",
	42:  "MINING",
	43:  "NEST_PROTECT",
	45:  "WHATSAPP_VIDEO",
	47:  "XBOX",
	48:  "QQ",
	52:  "ICECAST",
	53:  "PPLIVE",
	54:  "PPSTREAM",
	55:  "ZATTOO",
	56:  "SHOUTCAST",
	57:  "SOPCAST",
	58:  "TVANTS",
	59:  "TVUPLAYER",
	61:  "QQLIVE",
	62:  "THUNDER",
	63:  "SOULSEEK",
	64:  "CERTIFICATELESS_SSL",
	66:  "ANYTHING_IN_ANYTHING",
	69:  "AOL_INSTANT_MESSENGER",
	71:  "BATTLEFIELD",
	74:  "STEAM",
	75:  "HALFLIFE2",
	89:  "VNC",
	90:  "PCANYWHERE",
	93:  "NNTP",
	94:  "MGCP",
	95:  "IAX",
	97:  "AFP",
	98:  "STEALTHNET",
	99:  "AIMINI",
	104: "ARMAGETRON",
	105: "CROSSFIRE",
	106: "DOFUS",
	107: "FIESTA",
	108: "FLORENSIA",
	109: "GUILDWARS",
	110: "ACTIVESYNC",
	113: "MAPLESTORY",
	114: "MSSQL_TDS",
	115: "PPTP",
	116: "WARCRAFT3",
	117: "WORLDOFKUNGFU",
	121: "DROPBOX",
	125: "SKYPE_FOR_BUSINESS",
	128: "NETFLOW",
	129: "SFLOW",
	130: "HTTP_CONNECT",
	131: "HTTP_PROXY",
	132: "CITRIX",
	138: "CHECKMK",
	139: "AJP",
	142: "WHATSAPP",
	144: "VIBER",
	148: "TEAMVIEWER",
	150: "LOTUS_NOTES",
	151: "SAP",
	152: "GPRS_TUNNELING",
	153: "WS_DISCOVERY",
	155: "REMOTE_SCAN",
	156: "SPOTIFY",
	160: "NEW_OFFICE_ENVIRONMENT",
	161: "CISCO_VPN",
	162: "TEAMSPEAK",
	164: "SKINNY",
	166: "RSYNC",
	167: "ORACLE",
	168: "CORBA",
	170: "WHOIS",
	173: "NINTENDO",
	174: "REAL_TIME_MESSAGING",
	181: "H248_MGCP",
	183: "PANDO_MEDIA_BOOSTER",
	184: "VHUA",
	185: "TELEGRAM",
	189: "WHATSAPP_STUN",
	190: "EAQ",
	191: "OOKLA_SPEEDTEST",
	194: "KAKAOTALK_VOICE",
	198: "MPEG_TRANSPORT_STREAM",
	201: "GOOGLE_HANGOUT",
	204: "BJNP",
	207: "SMPP",
	209: "TINC",
	213: "STARCRAFT",
	214: "TEREDO",
	216: "EEP",
	223: "RX",
	226: "GIT",
	235: "CSGO",
	238: "APPLE_PUSH",
	244: "DTLS",
	245: "GOOGLE_MEET_DUO",
	246: "WHATSAPP_CALL",
	247: "TEAMS",
	248: "ZOOM",
	255: "SNAPCHAT_CALL",
	432: "NEXON",
}
