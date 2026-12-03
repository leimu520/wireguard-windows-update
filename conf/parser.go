/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package conf

import (
	"encoding/base64"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/text/encoding/unicode"

	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/l18n"
)

type ParseError struct {
	why      string
	offender string
}

func (e *ParseError) Error() string {
	return l18n.Sprintf("%s: %q", e.why, e.offender)
}

func parseIPCidr(s string) (netip.Prefix, error) {
	ipcidr, err := netip.ParsePrefix(s)
	if err == nil {
		return ipcidr, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, &ParseError{l18n.Sprintf("Invalid IP address: "), s}
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func parseEndpoint(s string) (*Endpoint, error) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return nil, &ParseError{l18n.Sprintf("Missing port from endpoint"), s}
	}
	host, portStr := s[:i], s[i+1:]
	if len(host) < 1 {
		return nil, &ParseError{l18n.Sprintf("Invalid endpoint host"), host}
	}
	port, err := parsePort(portStr)
	if err != nil {
		return nil, err
	}
	hostColon := strings.IndexByte(host, ':')
	if host[0] == '[' || host[len(host)-1] == ']' || hostColon >= 0 {
		err := &ParseError{l18n.Sprintf("Brackets must contain an IPv6 address"), host}
		if len(host) > 3 && host[0] == '[' && host[len(host)-1] == ']' && hostColon > 0 {
			end := len(host) - 1
			if i := strings.LastIndexByte(host, '%'); i > 1 {
				end = i
			}
			maybeV6, err2 := netip.ParseAddr(host[1:end])
			if err2 != nil || !maybeV6.Is6() {
				return nil, err
			}
		} else {
			return nil, err
		}
		host = host[1 : len(host)-1]
	}
	return &Endpoint{host, port}, nil
}

func parseMTU(s string) (uint16, error) {
	m, err := strconv.Atoi(s)
	if err != nil {
		return 0, err
	}
	if m < 576 || m > 65535 {
		return 0, &ParseError{l18n.Sprintf("Invalid MTU"), s}
	}
	return uint16(m), nil
}

func parsePort(s string) (uint16, error) {
	m, err := strconv.Atoi(s)
	if err != nil {
		return 0, err
	}
	if m < 0 || m > 65535 {
		return 0, &ParseError{l18n.Sprintf("Invalid port"), s}
	}
	return uint16(m), nil
}

func parsePersistentKeepalive(s string) (uint16, error) {
	if s == "off" {
		return 0, nil
	}
	m, err := strconv.Atoi(s)
	if err != nil {
		return 0, err
	}
	if m < 0 || m > 65535 {
		return 0, &ParseError{l18n.Sprintf("Invalid persistent keepalive"), s}
	}
	return uint16(m), nil
}

func parseTableOff(s string) (bool, error) {
	if s == "off" {
		return true, nil
	} else if s == "auto" || s == "main" {
		return false, nil
	}
	_, err := strconv.ParseUint(s, 10, 32)
	return false, err
}

func parseOnOff(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "on", "true", "yes", "1":
		return true, nil
	case "off", "false", "no", "0":
		return false, nil
	}
	return false, &ParseError{l18n.Sprintf("Invalid on/off value"), s}
}

// parseProbeTarget accepts the host:port form used by the reconnect probe, with
// an optional /path suffix that only the http method makes use of.
func parseProbeTarget(s string) (string, error) {
	address, path, hasPath := strings.Cut(s, "/")
	if _, err := parseEndpoint(address); err != nil {
		return "", err
	}
	if hasPath && len(path) != 0 && strings.ContainsAny(path, " \t") {
		return "", &ParseError{l18n.Sprintf("Invalid probe path"), s}
	}
	return s, nil
}

func parseReconnectMethod(s string) (string, error) {
	switch strings.ToLower(s) {
	case "http", "tcp":
		return strings.ToLower(s), nil
	}
	return "", &ParseError{l18n.Sprintf("Probe method must be http or tcp"), s}
}

// ValidateProbeTarget reports whether s is an acceptable ReconnectProbe value.
// It exists so that the user interface can reject a bad probe target in the
// same words the configuration parser would use, instead of keeping a second
// copy of the rules that could drift.
func ValidateProbeTarget(s string) error {
	_, err := parseProbeTarget(s)
	return err
}

// parseNetCheckMode accepts the two ways of combining the network checks, plus
// the switch that turns them off.
func parseNetCheckMode(s string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "all", "any", "off":
		return strings.ToLower(strings.TrimSpace(s)), nil
	}
	return "", &ParseError{l18n.Sprintf("Network check mode must be all, any or off"), s}
}

// maxNetCheckTargets bounds the list. Every target costs a goroutine and a
// connection attempt per check, and the checks run every few seconds, so an
// accidental paste of a thousand addresses would be a self-inflicted load.
const maxNetCheckTargets = 8

// parseNetCheckTargets accepts a comma-separated list of addresses to test the
// network with, each either host:port or a bare address.
//
// Only literal addresses are accepted. A hostname here would need the resolver
// this check exists to work without: the whole point is that the machine can be
// judged while DNS is dead, and a target that has to be resolved turns the
// check into a second victim of the outage.
func parseNetCheckTargets(s string) (string, error) {
	var cleaned []string
	if strings.TrimSpace(s) != "" {
		for _, target := range strings.Split(s, ",") {
			target = strings.TrimSpace(target)
			if target == "" {
				continue
			}
			if err := validateNetCheckTarget(target); err != nil {
				return "", err
			}
			cleaned = append(cleaned, target)
		}
	}
	if len(cleaned) > maxNetCheckTargets {
		return "", &ParseError{l18n.Sprintf("Too many network check targets, at most %d are allowed", maxNetCheckTargets), s}
	}
	return strings.Join(cleaned, ", "), nil
}

// validateNetCheckTarget accepts an IPv4 or IPv6 literal with an optional port.
func validateNetCheckTarget(target string) error {
	host, port := target, ""
	if h, p, err := net.SplitHostPort(target); err == nil {
		host, port = h, p
		if port == "" {
			return &ParseError{l18n.Sprintf("Invalid port"), target}
		}
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if _, err := netip.ParseAddr(host); err != nil {
		return &ParseError{l18n.Sprintf("Network check targets must be literal addresses such as 223.5.5.5:443, because the check has to work while name resolution does not"), target}
	}
	if port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return &ParseError{l18n.Sprintf("Invalid port"), target}
		}
	}
	return nil
}

// ValidateNetCheckTargets reports whether s is an acceptable
// ReconnectNetCheckTargets value, in the same words the parser would use, so
// that the dialog cannot save something the parser will later refuse.
func ValidateNetCheckTargets(s string) error {
	_, err := parseNetCheckTargets(s)
	return err
}

// netCheckSignalNames are the signals the network verdict combines, in the
// canonical order the parser normalises a configured subset into. The order
// makes two files that list the same subset in different orders produce the
// same configuration, which keeps the round-trip tests honest.
var netCheckSignalNames = []string{"route", "gateway", "tcp", "dns"}

// parseNetCheckSignals accepts a comma-separated subset of the check names as
// the ReconnectNetCheckSignals value. An empty value means every check runs,
// which is the default and stores as the empty string, so that a configuration
// that never mentions the key comes back out without it.
func parseNetCheckSignals(s string) (string, error) {
	requested := map[string]bool{}
	if strings.TrimSpace(s) != "" {
		for _, name := range strings.Split(s, ",") {
			name = strings.ToLower(strings.TrimSpace(name))
			if name == "" {
				continue
			}
			known := false
			for _, valid := range netCheckSignalNames {
				if name == valid {
					known = true
					break
				}
			}
			if !known {
				return "", &ParseError{l18n.Sprintf("Network check signals must be a comma-separated list of route, gateway, tcp and dns"), name}
			}
			requested[name] = true
		}
	}
	if len(requested) == 0 {
		// A line that is present but names no signal is a typo, not a
		// default: the sibling keys all reject an empty value, and silently
		// reading it as "run everything" would hide exactly the kind of
		// mistake this parser exists to catch.
		if strings.TrimSpace(s) != "" {
			return "", &ParseError{l18n.Sprintf("Network check signals must be a comma-separated list of route, gateway, tcp and dns"), s}
		}
		return "", nil
	}
	var cleaned []string
	for _, name := range netCheckSignalNames {
		if requested[name] {
			cleaned = append(cleaned, name)
		}
	}
	return strings.Join(cleaned, ", "), nil
}

// ValidateNetCheckSignals reports whether s is an acceptable
// ReconnectNetCheckSignals value, in the same words the parser would use, so
// that the dialog cannot save something the parser will later refuse.
func ValidateNetCheckSignals(s string) error {
	_, err := parseNetCheckSignals(s)
	return err
}

// parseBoundedUint parses a positive number that has to fit in a uint16.
func parseBoundedUint(s, what string) (uint16, error) {
	m, err := strconv.Atoi(s)
	if err != nil {
		return 0, &ParseError{l18n.Sprintf("Invalid %s", what), s}
	}
	if m < 1 || m > 65535 {
		return 0, &ParseError{l18n.Sprintf("%s must be between 1 and 65535", what), s}
	}
	return uint16(m), nil
}

// parseWebhookURL accepts an absolute http or https URL.
func parseWebhookURL(s string) (string, error) {
	parsed, err := url.Parse(s)
	if err != nil {
		return "", &ParseError{l18n.Sprintf("Invalid webhook URL: %v", err), s}
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", &ParseError{l18n.Sprintf("Webhook URL must use http or https"), s}
	}
	if len(parsed.Host) == 0 {
		return "", &ParseError{l18n.Sprintf("Webhook URL is missing a host"), s}
	}
	return s, nil
}

func parseKeyBase64(s string) (*Key, error) {
	k, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, &ParseError{l18n.Sprintf("Invalid key: %v", err), s}
	}
	if len(k) != KeyLength {
		return nil, &ParseError{l18n.Sprintf("Keys must decode to exactly 32 bytes"), s}
	}
	var key Key
	copy(key[:], k)
	return &key, nil
}

func splitList(s string) ([]string, error) {
	var out []string
	for split := range strings.SplitSeq(s, ",") {
		trim := strings.TrimSpace(split)
		if len(trim) == 0 {
			return nil, &ParseError{l18n.Sprintf("Two commas in a row"), s}
		}
		out = append(out, trim)
	}
	return out, nil
}

type parserState int

const (
	inInterfaceSection parserState = iota
	inPeerSection
	notInASection
)

func (c *Config) maybeAddPeer(p *Peer) {
	if p != nil {
		c.Peers = append(c.Peers, *p)
	}
}

func FromWgQuick(s, name string) (*Config, error) {
	if !TunnelNameIsValid(name) {
		return nil, &ParseError{l18n.Sprintf("Tunnel name is not valid"), name}
	}
	lines := strings.Split(s, "\n")
	parserState := notInASection
	conf := Config{Name: name}
	sawPrivateKey := false
	var peer *Peer
	var pendingComments []string
	for _, line := range lines {
		code, after, hasComment := strings.Cut(line, "#")
		comment := ""
		if hasComment {
			comment = "#" + strings.TrimRight(after, " \t\r")
		}
		stripped := strings.TrimSpace(code)
		if len(stripped) == 0 {
			if len(comment) != 0 {
				pendingComments = append(pendingComments, comment)
			} else {
				pendingComments = append(pendingComments, "")
			}
			continue
		}
		key, val, hasValue := strings.Cut(stripped, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "[interface]" && !hasValue {
			conf.maybeAddPeer(peer)
			peer = nil
			parserState = inInterfaceSection
			h := &conf.Interface.Comments.Header
			h.Before = append(h.Before, pendingComments...)
			if len(comment) != 0 {
				if len(h.Suffix) == 0 {
					h.Suffix = comment
				} else {
					h.Suffix += " " + comment
				}
			}
			pendingComments = nil
			continue
		}
		if key == "[peer]" && !hasValue {
			conf.maybeAddPeer(peer)
			peer = &Peer{}
			peer.Comments.Header = Comments{Before: pendingComments, Suffix: comment}
			pendingComments = nil
			parserState = inPeerSection
			continue
		}
		if parserState == notInASection {
			return nil, &ParseError{l18n.Sprintf("Line must occur in a section"), stripped}
		}
		if !hasValue {
			return nil, &ParseError{l18n.Sprintf("Config key is missing an equals separator"), stripped}
		}
		switch key {
		case "preup", "postup", "predown", "postdown":
			_, val, _ = strings.Cut(line, "=")
			comment = ""
		}
		val = strings.TrimSpace(val)
		if len(val) == 0 {
			return nil, &ParseError{l18n.Sprintf("Key must have a value"), stripped}
		}
		section := &conf.Interface.Comments
		if parserState == inPeerSection {
			section = &peer.Comments
		}
		if len(pendingComments) != 0 || len(comment) != 0 {
			if section.Lines == nil {
				section.Lines = make(map[string]Comments)
			}
			c := section.Lines[key]
			c.Before = append(c.Before, pendingComments...)
			if len(comment) != 0 {
				if len(c.Suffix) == 0 {
					c.Suffix = comment
				} else {
					c.Suffix += " " + comment
				}
			}
			section.Lines[key] = c
		}
		pendingComments = nil
		if parserState == inInterfaceSection {
			switch key {
			case "privatekey":
				k, err := parseKeyBase64(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.PrivateKey = *k
				sawPrivateKey = true
			case "listenport":
				p, err := parsePort(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.ListenPort = p
			case "mtu":
				m, err := parseMTU(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.MTU = m
			case "address":
				addresses, err := splitList(val)
				if err != nil {
					return nil, err
				}
				for _, address := range addresses {
					a, err := parseIPCidr(address)
					if err != nil {
						return nil, err
					}
					conf.Interface.Addresses = append(conf.Interface.Addresses, a)
				}
			case "dns":
				addresses, err := splitList(val)
				if err != nil {
					return nil, err
				}
				for _, address := range addresses {
					a, err := netip.ParseAddr(address)
					if err != nil {
						conf.Interface.DNSSearch = append(conf.Interface.DNSSearch, address)
					} else {
						conf.Interface.DNS = append(conf.Interface.DNS, a)
					}
				}
			case "preup":
				conf.Interface.PreUp = val
			case "postup":
				conf.Interface.PostUp = val
			case "predown":
				conf.Interface.PreDown = val
			case "postdown":
				conf.Interface.PostDown = val
			case "table":
				tableOff, err := parseTableOff(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.TableOff = tableOff
			case "autoreconnect":
				enabled, err := parseOnOff(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.AutoReconnectOff = !enabled
			case "reconnectmethod":
				method, err := parseReconnectMethod(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.ReconnectMethod = method
			case "reconnectprobe":
				probe, err := parseProbeTarget(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.ReconnectProbe = probe
			case "reconnectinterval":
				seconds, err := parseBoundedUint(val, l18n.Sprintf("probe interval"))
				if err != nil {
					return nil, err
				}
				conf.Interface.ReconnectInterval = seconds
			case "reconnecttimeout":
				seconds, err := parseBoundedUint(val, l18n.Sprintf("probe timeout"))
				if err != nil {
					return nil, err
				}
				conf.Interface.ReconnectTimeout = seconds
			case "reconnectthreshold":
				count, err := parseBoundedUint(val, l18n.Sprintf("failure threshold"))
				if err != nil {
					return nil, err
				}
				conf.Interface.ReconnectThreshold = count
			case "reconnectwebhook":
				webhook, err := parseWebhookURL(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.ReconnectWebhook = webhook
			case "reconnectnetcheck":
				mode, err := parseNetCheckMode(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.ReconnectNetCheck = mode
			case "reconnectnetchecktargets":
				targets, err := parseNetCheckTargets(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.ReconnectNetCheckTargets = targets
			case "reconnectnetchecksignals":
				signals, err := parseNetCheckSignals(val)
				if err != nil {
					return nil, err
				}
				conf.Interface.ReconnectNetCheckSignals = signals
			default:
				return nil, &ParseError{l18n.Sprintf("Invalid key for [Interface] section"), key}
			}
		} else if parserState == inPeerSection {
			switch key {
			case "publickey":
				k, err := parseKeyBase64(val)
				if err != nil {
					return nil, err
				}
				peer.PublicKey = *k
			case "presharedkey":
				k, err := parseKeyBase64(val)
				if err != nil {
					return nil, err
				}
				peer.PresharedKey = *k
			case "allowedips":
				addresses, err := splitList(val)
				if err != nil {
					return nil, err
				}
				for _, address := range addresses {
					a, err := parseIPCidr(address)
					if err != nil {
						return nil, err
					}
					peer.AllowedIPs = append(peer.AllowedIPs, a)
				}
			case "persistentkeepalive":
				p, err := parsePersistentKeepalive(val)
				if err != nil {
					return nil, err
				}
				peer.PersistentKeepalive = p
			case "endpoint":
				e, err := parseEndpoint(val)
				if err != nil {
					return nil, err
				}
				peer.Endpoint = *e
			default:
				return nil, &ParseError{l18n.Sprintf("Invalid key for [Peer] section"), key}
			}
		}
	}
	conf.maybeAddPeer(peer)

	pruneComments := func(run []string, dropLeading, dropTrailing bool) []string {
		var out []string
		for _, line := range run {
			if line == "" && len(out) != 0 && out[len(out)-1] == "" {
				continue
			}
			out = append(out, line)
		}
		if dropLeading && len(out) != 0 && out[0] == "" {
			out = out[1:]
		}
		if dropTrailing && len(out) != 0 && out[len(out)-1] == "" {
			out = out[:len(out)-1]
		}
		if len(out) == 0 || len(out) == 1 && out[0] == "" {
			return nil
		}
		return out
	}
	pruneSectionComments := func(s *SectionComments) {
		s.Header.Before = pruneComments(s.Header.Before, true, false)
		for key, c := range s.Lines {
			c.Before = pruneComments(c.Before, false, false)
			if len(c.Before) == 0 && len(c.Suffix) == 0 {
				delete(s.Lines, key)
			} else {
				s.Lines[key] = c
			}
		}
		if len(s.Lines) == 0 {
			s.Lines = nil
		}
	}

	conf.TrailingComments = pruneComments(pendingComments, false, true)
	pruneSectionComments(&conf.Interface.Comments)
	for i := range conf.Peers {
		pruneSectionComments(&conf.Peers[i].Comments)
	}

	if !sawPrivateKey {
		return nil, &ParseError{l18n.Sprintf("An interface must have a private key"), l18n.Sprintf("[none specified]")}
	}
	for _, p := range conf.Peers {
		if p.PublicKey.IsZero() {
			return nil, &ParseError{l18n.Sprintf("All peers must have public keys"), l18n.Sprintf("[none specified]")}
		}
	}

	return &conf, nil
}

func FromWgQuickWithUnknownEncoding(s, name string) (*Config, error) {
	c, firstErr := FromWgQuick(s, name)
	if firstErr == nil {
		return c, nil
	}
	for _, encoding := range unicode.All {
		decoded, err := encoding.NewDecoder().String(s)
		if err == nil {
			c, err := FromWgQuick(decoded, name)
			if err == nil {
				return c, nil
			}
		}
	}
	return nil, firstErr
}

func FromDriverConfiguration(interfaze *driver.Interface, existingConfig *Config) *Config {
	conf := Config{
		Name: existingConfig.Name,
		Interface: Interface{
			Addresses: existingConfig.Interface.Addresses,
			DNS:       existingConfig.Interface.DNS,
			DNSSearch: existingConfig.Interface.DNSSearch,
			MTU:       existingConfig.Interface.MTU,
			PreUp:     existingConfig.Interface.PreUp,
			PostUp:    existingConfig.Interface.PostUp,
			PreDown:   existingConfig.Interface.PreDown,
			PostDown:  existingConfig.Interface.PostDown,
			TableOff:  existingConfig.Interface.TableOff,

			// The driver knows nothing about these. They are client-side
			// policy that only ever lives in the configuration file, so they
			// have to be carried across from the stored configuration
			// explicitly. Leaving them out would be invisible in the file but
			// visible in the interface: the configuration view shows the
			// runtime configuration while a tunnel is up and the stored one
			// while it is down, so a tunnel would appear to lose its reconnect
			// settings simply by being started.
			AutoReconnectOff:         existingConfig.Interface.AutoReconnectOff,
			ReconnectMethod:          existingConfig.Interface.ReconnectMethod,
			ReconnectProbe:           existingConfig.Interface.ReconnectProbe,
			ReconnectInterval:        existingConfig.Interface.ReconnectInterval,
			ReconnectTimeout:         existingConfig.Interface.ReconnectTimeout,
			ReconnectThreshold:       existingConfig.Interface.ReconnectThreshold,
			ReconnectWebhook:         existingConfig.Interface.ReconnectWebhook,
			ReconnectNetCheck:        existingConfig.Interface.ReconnectNetCheck,
			ReconnectNetCheckTargets: existingConfig.Interface.ReconnectNetCheckTargets,
			ReconnectNetCheckSignals: existingConfig.Interface.ReconnectNetCheckSignals,
		},
	}
	if interfaze.Flags&driver.InterfaceHasPrivateKey != 0 {
		conf.Interface.PrivateKey = interfaze.PrivateKey
	}
	if interfaze.Flags&driver.InterfaceHasListenPort != 0 {
		conf.Interface.ListenPort = interfaze.ListenPort
	}
	var p *driver.Peer
	for i := uint32(0); i < interfaze.PeerCount; i++ {
		if p == nil {
			p = interfaze.FirstPeer()
		} else {
			p = p.NextPeer()
		}
		peer := Peer{}
		if p.Flags&driver.PeerHasPublicKey != 0 {
			peer.PublicKey = p.PublicKey
		}
		if p.Flags&driver.PeerHasPresharedKey != 0 {
			peer.PresharedKey = p.PresharedKey
		}
		if p.Flags&driver.PeerHasEndpoint != 0 {
			peer.Endpoint.Port = p.Endpoint.Port()
			peer.Endpoint.Host = p.Endpoint.Addr().String()
		}
		if p.Flags&driver.PeerHasPersistentKeepalive != 0 {
			peer.PersistentKeepalive = p.PersistentKeepalive
		}
		peer.TxBytes = Bytes(p.TxBytes)
		peer.RxBytes = Bytes(p.RxBytes)
		if p.LastHandshake != 0 {
			peer.LastHandshakeTime = HandshakeTime((p.LastHandshake - 116444736000000000) * 100)
		}
		var a *driver.AllowedIP
		for j := uint32(0); j < p.AllowedIPsCount; j++ {
			if a == nil {
				a = p.FirstAllowedIP()
			} else {
				a = a.NextAllowedIP()
			}
			var ip netip.Addr
			if a.AddressFamily == windows.AF_INET {
				ip = netip.AddrFrom4(*(*[4]byte)(a.Address[:4]))
			} else if a.AddressFamily == windows.AF_INET6 {
				ip = netip.AddrFrom16(*(*[16]byte)(a.Address[:16]))
			}
			peer.AllowedIPs = append(peer.AllowedIPs, netip.PrefixFrom(ip, int(a.Cidr)))
		}
		conf.Peers = append(conf.Peers, peer)
	}
	return &conf
}
