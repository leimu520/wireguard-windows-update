/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package reconnect

import (
	"fmt"
	"net"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// This file answers a question the tunnel watchdog cannot answer on its own:
// is there a network at all?
//
// It matters because of where a client sits. On a router the tunnel is bolted
// on top of an uplink that is always there, so "the tunnel is down" always
// means "the tunnel is what needs fixing". On a laptop the uplink itself comes
// and goes, and while it is gone every recovery action is not merely useless
// but actively harmful: DNS lookups block for seconds each, listen ports get
// rotated for a path that does not exist, the escalation ladder spends its
// rungs, and the quiet window strips the peers so that the tunnel is left in
// pieces for whenever the network does come back.
//
// Worse, a full-tunnel client is a special case of a deadlock: while the
// session is down, the interface still owns the default route and the DNS
// configuration, so the machine cannot resolve names — including the endpoint
// hostname that would fix it, and including the hostnames of the resolvers we
// fall back to. Short outages hide this because the resolver cache still holds
// an answer; long ones do not.
//
// The question is therefore asked in several independent ways, because a single
// probe is a single point of failure for the *judgement*, not just for the
// network: a firewall that drops one probe address, or one dead target inside a
// perfectly healthy network, must not be able to convince the watchdog that the
// machine is offline and switch its self-healing off. Each check is one signal,
// and the signals are combined:
//
//	route    a non-tunnel interface holds a default route and has an address.
//	         Pure reading of the routing table, no traffic at all.
//	gateway  an ICMP echo to that interface's own default gateway is answered.
//	         The gateway is on-link, so the echo cannot be routed into the
//	         tunnel, and it answers a different question from the other two:
//	         whether the local link is alive at all.
//	tcp      a literal public address answers a TCP connection, with the socket
//	       bound to that interface's own address so the packet cannot be
//	       swallowed by the tunnel's dead 0.0.0.0/0. Never a hostname: a probe
//	       that had to resolve a name would fail exactly when it is needed.
//	dns      a public resolver answers a query for a fixed name, over plain DNS
//	         to a literal address, also bound to the uplink. This one covers the
//	         case the TCP signal cannot: a network that passes traffic but has
//	         lost its resolver path.
//
// The verdict is then combined according to the configured mode:
//
//	all (default)  the network counts as gone only when every signal says so.
//	               One signal that works keeps the watchdog healing, which is
//	               the safe direction to be wrong in.
//	any            any failing signal is enough to count the network as gone.
//	               Sharper, and for the same reason able to be wrong.
//	off            the check is not run at all.

const (
	// NetCheckAll requires every signal to fail before the network is called
	// gone.
	NetCheckAll = "all"
	// NetCheckAny treats a single failing signal as proof.
	NetCheckAny = "any"
	// NetCheckOff disables the check entirely, which restores the behaviour of
	// a watchdog that only ever looks at the tunnel: every recovery attempt is
	// made, whether or not the machine could possibly make it work.
	NetCheckOff = "off"
)

// ParseNetCheckMode maps a configured value onto a mode, defaulting to the
// conservative one.
func ParseNetCheckMode(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case NetCheckAny:
		return NetCheckAny
	case NetCheckOff:
		return NetCheckOff
	}
	return NetCheckAll
}

// NetCheckEnabled reports whether the configured value asks for the check at
// all. An empty value means the default, which is on.
func NetCheckEnabled(s string) bool {
	return !strings.EqualFold(strings.TrimSpace(s), NetCheckOff)
}

// DefaultNetCheckTargets are literal addresses used by the tcp signal. Port 443
// rather than 53 is deliberate: plenty of corporate networks block outbound
// DNS, and none of them block outbound TLS. The set spans three operators so
// that one blocked address cannot decide the verdict on its own, and it spans
// both address families so that an IPv6-only uplink — where every socket bound
// to a v6 source cannot reach a v4 target — still has something to reach.
var DefaultNetCheckTargets = []string{
	"223.5.5.5:443",
	"223.6.6.6:443",
	"1.1.1.1:443",
	"[2400:3200::1]:443",
	"[2606:4700:4700::1111]:443",
}

// DefaultNetCheckDNSName is the name the dns signal resolves. It is the same
// name the DoH fallback uses, so a network that can resolve it can also be
// asked over HTTPS.
const DefaultNetCheckDNSName = "dns.alidns.com"

// Signal is one way of asking whether the machine has a network.
type Signal struct {
	Name   string
	Up     bool
	Detail string
}

// NetVerdict is the combined answer, kept alongside everything that produced it
// so that one value can both drive the decision and explain it in the log.
type NetVerdict struct {
	Up        bool
	Mode      string
	Interface string
	Source    net.IP
	Signals   []Signal
}

func (v NetVerdict) Detail() string {
	parts := make([]string, 0, len(v.Signals))
	for _, signal := range v.Signals {
		state := "down"
		if signal.Up {
			state = "up"
		}
		parts = append(parts, fmt.Sprintf("%s=%s (%s)", signal.Name, state, signal.Detail))
	}
	return strings.Join(parts, ", ")
}

// verdictInterrupted reports whether the caller asked the check to stop, and
// records that in the verdict. An interrupted check must never be read as "the
// network is gone": the caller is shutting down, and saying so keeps the
// watchdog from acting on half a measurement.
func verdictInterrupted(interrupt <-chan struct{}, v *NetVerdict) bool {
	if interrupt == nil {
		return false
	}
	select {
	case <-interrupt:
		v.Up = true
		v.Signals = append(v.Signals, Signal{Name: "check", Up: true, Detail: "interrupted before the check finished"})
		return true
	default:
		return false
	}
}

// NetCheckOptions configures one check.
type NetCheckOptions struct {
	// Exclude is the tunnel's own adapter, which must never be mistaken for
	// the uplink: its default route is exactly the dead path in question.
	Exclude winipcfg.LUID
	Mode    string
	Targets []string
	DNSName string
	Timeout time.Duration
	// Interrupt is checked between signals so that a service that is shutting
	// down does not have to wait out a full check, which is several seconds
	// when the machine is offline.
	Interrupt <-chan struct{}
}

// CheckNetwork runs every signal and combines them into one verdict.
func CheckNetwork(opts NetCheckOptions) NetVerdict {
	v := NetVerdict{Mode: ParseNetCheckMode(opts.Mode)}
	if v.Mode == NetCheckOff {
		// Switched off means "never hold the watchdog back": the verdict is
		// always that a network is there, and the log line says why nothing was
		// actually measured.
		v.Up = true
		v.Signals = []Signal{{Name: "check", Up: true, Detail: "disabled by configuration"}}
		return v
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	uplinks, routeErr := defaultUplinks(opts.Exclude)

	route := Signal{Name: "route"}
	switch {
	case routeErr != nil:
		route.Detail = fmt.Sprintf("unable to read the routing table: %v", routeErr)
	case len(uplinks) == 0:
		route.Detail = "no interface other than the tunnel holds a default route"
	default:
		u := uplinks[0]
		route.Up = true
		route.Detail = fmt.Sprintf("default route through %s", u.name)
		v.Interface = u.name
		if u.source4 != nil {
			v.Source = u.source4
		} else {
			v.Source = u.source6
		}
	}
	v.Signals = append(v.Signals, route)

	// winner records the interface that actually answered, which is the one the
	// interface name and bind address are taken from. Using the first candidate
	// instead would bind the DNS query to an interface that could be down while
	// another one carries the traffic.
	winner := -1

	gateway := Signal{Name: "gateway"}
	if len(uplinks) == 0 {
		gateway.Detail = "no interface to test through"
	} else {
		// An echo to a gateway on the local link answers in milliseconds or not
		// at all, so one second is generous. Capping here keeps the signal from
		// costing a full timeout per candidate interface.
		pingTimeout := timeout
		if pingTimeout > time.Second {
			pingTimeout = time.Second
		}
		// Every candidate is pinged at once rather than in turn: the first
		// answer decides the winner, and N interfaces cost N×1 second
		// serially but one second in parallel — time the tcp and dns signals
		// would otherwise spend waiting behind the failures.
		type gatewayAnswer struct {
			ok     bool
			detail string
			index  int
		}
		results := make(chan gatewayAnswer, len(uplinks))
		for i := range uplinks {
			if !uplinks[i].gateway.IsValid() {
				results <- gatewayAnswer{detail: fmt.Sprintf("%s reports no gateway", uplinks[i].name), index: i}
				continue
			}
			go func(i int) {
				roundTrip, err := pingIPv4(uplinks[i].gateway, pingTimeout)
				if err != nil {
					results <- gatewayAnswer{detail: err.Error(), index: i}
					return
				}
				results <- gatewayAnswer{ok: true, index: i, detail: fmt.Sprintf("pinged %s on %s in %v", uplinks[i].gateway, uplinks[i].name, roundTrip.Round(time.Millisecond))}
			}(i)
		}
		var failures []string
		// IcmpSendEcho returns within pingTimeout, so collecting every answer
		// is bounded and keeps the failure details complete.
		for answered := 0; answered < len(uplinks); answered++ {
			answer := <-results
			if answer.ok {
				if !gateway.Up {
					gateway.Up = true
					gateway.Detail = answer.detail
					winner = answer.index
				}
				continue
			}
			failures = append(failures, answer.detail)
		}
		if !gateway.Up {
			gateway.Detail = strings.Join(failures, "; ")
		}
	}
	v.Signals = append(v.Signals, gateway)
	if verdictInterrupted(opts.Interrupt, &v) {
		return v
	}

	targets := opts.Targets
	if len(targets) == 0 {
		targets = DefaultNetCheckTargets
	}
	tcp := Signal{Name: "tcp"}
	if len(uplinks) == 0 {
		tcp.Detail = "no interface to test through"
	} else {
		// Interfaces are probed at once rather than in turn. probeTargets
		// already parallelises the targets of one interface because "the
		// interface is up but nothing answers" is the slow case; with several
		// candidates the same arithmetic applies to the interfaces themselves,
		// and serial probing would cost one full round per interface.
		type tcpAnswer struct {
			ok     bool
			detail string
			index  int
		}
		results := make(chan tcpAnswer, len(uplinks))
		for i := range uplinks {
			go func(i int) {
				ok, detail := probeTargets(uplinks[i], targets, timeout)
				results <- tcpAnswer{ok: ok, detail: detail, index: i}
			}(i)
		}
		var failures []string
		for answered := 0; answered < len(uplinks); answered++ {
			answer := <-results
			if answer.ok {
				if !tcp.Up {
					tcp.Up = true
					tcp.Detail = answer.detail
					winner = answer.index
				}
				continue
			}
			failures = append(failures, answer.detail)
		}
		if !tcp.Up {
			tcp.Detail = strings.Join(failures, "; ")
		}
	}
	v.Signals = append(v.Signals, tcp)
	if verdictInterrupted(opts.Interrupt, &v) {
		return v
	}
	if winner >= 0 {
		v.Interface = uplinks[winner].name
		if uplinks[winner].source4 != nil {
			v.Source = uplinks[winner].source4
		} else {
			v.Source = uplinks[winner].source6
		}
	}

	name := opts.DNSName
	if name == "" {
		name = DefaultNetCheckDNSName
	}
	dns := Signal{Name: "dns"}
	if len(uplinks) == 0 {
		dns.Detail = "no interface to test through"
	} else if addresses, err := ResolveOverPlainDNSAny(name, v.Source, timeout); err == nil && len(addresses) > 0 {
		dns.Up = true
		dns.Detail = fmt.Sprintf("%s resolved to %s", name, addresses[0])
	} else if err != nil {
		dns.Detail = fmt.Sprintf("plain DNS could not resolve %s: %v", name, err)
	} else {
		dns.Detail = fmt.Sprintf("plain DNS returned nothing for %s", name)
	}
	v.Signals = append(v.Signals, dns)

	if v.Mode == NetCheckAny {
		v.Up = true
		for _, signal := range v.Signals {
			if !signal.Up {
				v.Up = false
				break
			}
		}
		return v
	}
	for _, signal := range v.Signals {
		if signal.Up {
			v.Up = true
			break
		}
	}
	return v
}
