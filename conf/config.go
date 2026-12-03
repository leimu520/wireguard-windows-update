/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package conf

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/windows/l18n"
)

const KeyLength = 32

type Endpoint struct {
	Host string
	Port uint16
}

type (
	Key           [KeyLength]byte
	HandshakeTime time.Duration
	Bytes         uint64
)

type Config struct {
	Name      string
	Interface Interface
	Peers     []Peer

	TrailingComments []string
}

type Interface struct {
	PrivateKey Key
	Addresses  []netip.Prefix
	ListenPort uint16
	MTU        uint16
	DNS        []netip.Addr
	DNSSearch  []string
	PreUp      string
	PostUp     string
	PreDown    string
	PostDown   string
	TableOff   bool

	// AutoReconnectOff disables the endpoint re-resolution watchdog that
	// otherwise runs for every peer whose Endpoint is a hostname rather than a
	// literal address. It is named after the "off" spelling of the
	// AutoReconnect key, in the same way TableOff mirrors "Table = off", so
	// that the default of a missing key is "enabled".
	AutoReconnectOff bool

	// ReconnectMethod is how ReconnectProbe is probed: "http" to make a request
	// and treat any answer as proof that the tunnel works, or "tcp" to settle
	// for a completed connection. Empty means http.
	ReconnectMethod string

	// ReconnectProbe is an optional host:port inside the tunnel, with an
	// optional /path suffix for the http method, such as 10.122.10.1:80. When
	// set it is the health signal; when empty the age of the peer's last
	// handshake is used instead.
	ReconnectProbe string

	// ReconnectInterval, ReconnectTimeout and ReconnectThreshold are the probe
	// interval, the per-probe timeout and how many consecutive failures are
	// tolerated, in seconds and count respectively. Zero means "use the
	// default", so that a configuration that does not mention them behaves the
	// same as one that spells the defaults out.
	ReconnectInterval  uint16
	ReconnectTimeout   uint16
	ReconnectThreshold uint16

	// ReconnectWebhook is an optional URL that receives a text payload
	// whenever the watchdog declares the tunnel down, recovers it, or fails to.
	ReconnectWebhook string

	// ReconnectNetCheck decides how the machine's own network is judged before
	// the watchdog is allowed to work on the tunnel: "all" (the default) means
	// the network counts as gone only when every check fails, "any" means one
	// failing check is enough. The checks are independent — the routing table,
	// a TCP connection to a literal public address, and a plain-DNS query to a
	// literal public resolver — so "all" is what keeps one blocked probe
	// address from switching self-healing off.
	ReconnectNetCheck string

	// ReconnectNetCheckTargets overrides the addresses the TCP check tries, as
	// a comma-separated list of host:port or bare addresses. Empty means the
	// built-in set.
	ReconnectNetCheckTargets string

	// ReconnectNetCheckSignals restricts the network check to a subset of its
	// signals, as a comma-separated list of route, gateway, tcp and dns. An
	// empty value means every signal runs, which is the default; the verdict
	// is combined over the selected signals only.
	ReconnectNetCheckSignals string

	Comments SectionComments
}

type Peer struct {
	PublicKey           Key
	PresharedKey        Key
	AllowedIPs          []netip.Prefix
	Endpoint            Endpoint
	PersistentKeepalive uint16

	RxBytes           Bytes
	TxBytes           Bytes
	LastHandshakeTime HandshakeTime

	Comments SectionComments
}

type Comments struct {
	Before []string
	Suffix string
}

type SectionComments struct {
	Header Comments
	Lines  map[string]Comments
}

func (conf *Config) IntersectsWith(other *Config) bool {
	allRoutes := make(map[netip.Prefix]bool, len(conf.Interface.Addresses)*2+len(conf.Peers)*3)
	for _, a := range conf.Interface.Addresses {
		allRoutes[netip.PrefixFrom(a.Addr(), a.Addr().BitLen())] = true
		allRoutes[a.Masked()] = true
	}
	for i := range conf.Peers {
		for _, a := range conf.Peers[i].AllowedIPs {
			allRoutes[a.Masked()] = true
		}
	}
	for _, a := range other.Interface.Addresses {
		if allRoutes[netip.PrefixFrom(a.Addr(), a.Addr().BitLen())] {
			return true
		}
		if allRoutes[a.Masked()] {
			return true
		}
	}
	for i := range other.Peers {
		for _, a := range other.Peers[i].AllowedIPs {
			if allRoutes[a.Masked()] {
				return true
			}
		}
	}
	return false
}

func (e *Endpoint) String() string {
	if strings.IndexByte(e.Host, ':') != -1 {
		return fmt.Sprintf("[%s]:%d", e.Host, e.Port)
	}
	return fmt.Sprintf("%s:%d", e.Host, e.Port)
}

func (e *Endpoint) IsEmpty() bool {
	return len(e.Host) == 0
}

func (k *Key) String() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

func (k *Key) IsZero() bool {
	var zeros Key
	return subtle.ConstantTimeCompare(zeros[:], k[:]) == 1
}

func (k *Key) Public() *Key {
	key, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		panic(err)
	}
	return (*Key)(key.PublicKey().Bytes())
}

func NewPresharedKey() *Key {
	var k [KeyLength]byte
	rand.Read(k[:])
	return (*Key)(&k)
}

func NewPrivateKey() *Key {
	k := NewPresharedKey()
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k
}

func NewPrivateKeyFromString(b64 string) (*Key, error) {
	return parseKeyBase64(b64)
}

func (t HandshakeTime) IsEmpty() bool {
	return t == HandshakeTime(0)
}

func (t HandshakeTime) String() string {
	u := time.Unix(0, 0).Add(time.Duration(t)).Unix()
	n := time.Now().Unix()
	if u == n {
		return l18n.Sprintf("Now")
	} else if u > n {
		return l18n.Sprintf("System clock wound backward!")
	}
	left := n - u
	years := left / (365 * 24 * 60 * 60)
	left = left % (365 * 24 * 60 * 60)
	days := left / (24 * 60 * 60)
	left = left % (24 * 60 * 60)
	hours := left / (60 * 60)
	left = left % (60 * 60)
	minutes := left / 60
	seconds := left % 60
	s := make([]string, 0, 5)
	if years > 0 {
		s = append(s, l18n.Sprintf("%d year(s)", years))
	}
	if days > 0 {
		s = append(s, l18n.Sprintf("%d day(s)", days))
	}
	if hours > 0 {
		s = append(s, l18n.Sprintf("%d hour(s)", hours))
	}
	if minutes > 0 {
		s = append(s, l18n.Sprintf("%d minute(s)", minutes))
	}
	if seconds > 0 {
		s = append(s, l18n.Sprintf("%d second(s)", seconds))
	}
	timestamp := strings.Join(s, l18n.UnitSeparator())
	return l18n.Sprintf("%s ago", timestamp)
}

func (b Bytes) String() string {
	if b < 1024 {
		return l18n.Sprintf("%d\u00a0B", b)
	} else if b < 1024*1024 {
		return l18n.Sprintf("%.2f\u00a0KiB", float64(b)/1024)
	} else if b < 1024*1024*1024 {
		return l18n.Sprintf("%.2f\u00a0MiB", float64(b)/(1024*1024))
	} else if b < 1024*1024*1024*1024 {
		return l18n.Sprintf("%.2f\u00a0GiB", float64(b)/(1024*1024*1024))
	}
	return l18n.Sprintf("%.2f\u00a0TiB", float64(b)/(1024*1024*1024)/1024)
}

func (conf *Config) DeduplicateNetworkEntries() {
	m := make(map[string]bool, len(conf.Interface.Addresses))
	i := 0
	for _, addr := range conf.Interface.Addresses {
		s := addr.String()
		if m[s] {
			continue
		}
		m[s] = true
		conf.Interface.Addresses[i] = addr
		i++
	}
	conf.Interface.Addresses = conf.Interface.Addresses[:i]

	m = make(map[string]bool, len(conf.Interface.DNS))
	i = 0
	for _, addr := range conf.Interface.DNS {
		s := addr.String()
		if m[s] {
			continue
		}
		m[s] = true
		conf.Interface.DNS[i] = addr
		i++
	}
	conf.Interface.DNS = conf.Interface.DNS[:i]

	for peerIdx := range conf.Peers {
		peer := &conf.Peers[peerIdx]
		m = make(map[string]bool, len(peer.AllowedIPs))
		i = 0
		for _, addr := range peer.AllowedIPs {
			s := addr.String()
			if m[s] {
				continue
			}
			m[s] = true
			peer.AllowedIPs[i] = addr
			i++
		}
		peer.AllowedIPs = peer.AllowedIPs[:i]
	}
}

func (conf *Config) Redact() {
	conf.Interface.PrivateKey = Key{}
	conf.Interface.PreUp = ""
	conf.Interface.PostUp = ""
	conf.Interface.PreDown = ""
	conf.Interface.PostDown = ""
	conf.Interface.Comments = SectionComments{}
	for i := range conf.Peers {
		conf.Peers[i].PublicKey = Key{}
		binary.LittleEndian.PutUint64(conf.Peers[i].PublicKey[:8], uint64(i))
		conf.Peers[i].PresharedKey = Key{}
		conf.Peers[i].Comments = SectionComments{}
	}
	conf.TrailingComments = nil
}
