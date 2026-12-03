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

// The names of the four signals, which also are the accepted values of the
// ReconnectNetCheckSignals configuration key.
const (
	SignalRoute   = "route"
	SignalGateway = "gateway"
	SignalTCP     = "tcp"
	SignalDNS     = "dns"
)

// ParseSignalSet reads the configured ReconnectNetCheckSignals value into a
// set of signal names. An empty value selects every signal, which is the
// default; an unknown name is an error, because a typo that selected nothing
// would otherwise read as "no signal was asked for", which this package
// treats as "ask all of them" and silently ignore what was configured.
func ParseSignalSet(s string) (map[string]bool, error) {
	selected := map[string]bool{}
	for _, name := range strings.Split(s, ",") {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		switch name {
		case SignalRoute, SignalGateway, SignalTCP, SignalDNS:
			selected[name] = true
		default:
			return nil, fmt.Errorf("unknown network check signal %q", name)
		}
	}
	return selected, nil
}

// DescribeSignalSet names the signals a configuration value selects, for
// display. An empty or unparsable value means the default, which is every
// signal; the names come out in the canonical order the configuration parser
// normalises into.
func DescribeSignalSet(s string) string {
	selected, err := ParseSignalSet(s)
	if err != nil || len(selected) == 0 {
		return strings.Join([]string{SignalRoute, SignalGateway, SignalTCP, SignalDNS}, ", ")
	}
	var names []string
	for _, name := range []string{SignalRoute, SignalGateway, SignalTCP, SignalDNS} {
		if selected[name] {
			names = append(names, name)
		}
	}
	return strings.Join(names, ", ")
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
	// Signals is the configured ReconnectNetCheckSignals value: a
	// comma-separated subset of route, gateway, tcp and dns that limits which
	// signals run at all. An empty value means all of them, and the verdict is
	// combined over the selected signals only — a signal that was never asked
	// cannot vote, in either direction.
	Signals string
	// Interrupt is checked between signals so that a service that is shutting
	// down does not have to wait out a full check, which is several seconds
	// when the machine is offline.
	Interrupt <-chan struct{}
}

// CheckNetwork runs the selected signals and combines them into one verdict.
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

	// The configured subset decides which signals are asked at all. A value
	// the configuration parser rejected cannot reach here, and an empty value
	// means all of them; anything unparsable falls back to all of them too,
	// because "the check quietly stopped checking" is the one failure mode a
	// selection must not have.
	selected, selectedErr := ParseSignalSet(opts.Signals)
	if selectedErr != nil {
		selected = nil
	}
	asked := func(name string) bool {
		return len(selected) == 0 || selected[name]
	}

	// Which interface the verdict talks about, and which address later lookups
	// bind to, is routing-table metadata the signals need regardless of whether
	// the route signal itself is among the selected ones: a dns-only selection
	// still has to bind its query somewhere honest. The first candidate
	// answers that; a signal that actually answers overrides it below.
	if len(uplinks) > 0 {
		v.Interface = uplinks[0].name
		if uplinks[0].source4 != nil {
			v.Source = uplinks[0].source4
		} else {
			v.Source = uplinks[0].source6
		}
	}

	// winner records the interface that actually answered, which is the one the
	// interface name and bind address are taken from. Using the first candidate
	// instead would bind the DNS query to an interface that could be down while
	// another one carries the traffic.
	winner := -1

	if asked(SignalRoute) {
		signal, _ := measureRoute(uplinks, routeErr)
		v.Signals = append(v.Signals, signal)
	}
	if asked(SignalGateway) {
		signal, index := measureGateway(uplinks, timeout)
		if index >= 0 {
			winner = index
		}
		v.Signals = append(v.Signals, signal)
	}
	if verdictInterrupted(opts.Interrupt, &v) {
		return v
	}
	if asked(SignalTCP) {
		targets := opts.Targets
		if len(targets) == 0 {
			targets = DefaultNetCheckTargets
		}
		signal, index := measureTCP(uplinks, targets, timeout)
		if index >= 0 {
			winner = index
		}
		v.Signals = append(v.Signals, signal)
	}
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
	if asked(SignalDNS) {
		name := opts.DNSName
		if name == "" {
			name = DefaultNetCheckDNSName
		}
		v.Signals = append(v.Signals, measureDNS(uplinks, name, v.Source, timeout))
	}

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

// measureRoute reads the routing-table verdict out of the candidate list that
// defaultUplinks already produced; it sends no traffic.
func measureRoute(uplinks []uplink, routeErr error) (Signal, int) {
	signal := Signal{Name: SignalRoute}
	switch {
	case routeErr != nil:
		signal.Detail = fmt.Sprintf("unable to read the routing table: %v", routeErr)
	case len(uplinks) == 0:
		signal.Detail = "no interface other than the tunnel holds a default route"
	default:
		signal.Up = true
		signal.Detail = fmt.Sprintf("default route through %s", uplinks[0].name)
	}
	return signal, -1
}

// measureGateway pings every candidate's gateway at once and answers with the
// first signal that came back, together with the index of the interface that
// produced it, or -1 when none did.
func measureGateway(uplinks []uplink, timeout time.Duration) (Signal, int) {
	signal := Signal{Name: SignalGateway}
	if len(uplinks) == 0 {
		signal.Detail = "no interface to test through"
		return signal, -1
	}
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
	winner := -1
	// IcmpSendEcho returns within pingTimeout, so collecting every answer
	// is bounded and keeps the failure details complete.
	for answered := 0; answered < len(uplinks); answered++ {
		answer := <-results
		if answer.ok {
			if !signal.Up {
				signal.Up = true
				signal.Detail = answer.detail
				winner = answer.index
			}
			continue
		}
		failures = append(failures, answer.detail)
	}
	if !signal.Up {
		signal.Detail = strings.Join(failures, "; ")
	}
	return signal, winner
}

// measureTCP tries the public targets through every candidate interface at
// once and answers with the first signal that came back, together with the
// index of the interface that produced it, or -1 when none did.
func measureTCP(uplinks []uplink, targets []string, timeout time.Duration) (Signal, int) {
	signal := Signal{Name: SignalTCP}
	if len(uplinks) == 0 {
		signal.Detail = "no interface to test through"
		return signal, -1
	}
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
	winner := -1
	for answered := 0; answered < len(uplinks); answered++ {
		answer := <-results
		if answer.ok {
			if !signal.Up {
				signal.Up = true
				signal.Detail = answer.detail
				winner = answer.index
			}
			continue
		}
		failures = append(failures, answer.detail)
	}
	if !signal.Up {
		signal.Detail = strings.Join(failures, "; ")
	}
	return signal, winner
}

// measureDNS asks a public resolver for the fixed name over plain DNS, bound
// to the uplink's own address so the query cannot disappear into the tunnel.
func measureDNS(uplinks []uplink, name string, source net.IP, timeout time.Duration) Signal {
	signal := Signal{Name: SignalDNS}
	if len(uplinks) == 0 {
		signal.Detail = "no interface to test through"
		return signal
	}
	if addresses, err := ResolveOverPlainDNSAny(name, source, timeout); err == nil && len(addresses) > 0 {
		signal.Up = true
		signal.Detail = fmt.Sprintf("%s resolved to %s", name, addresses[0])
	} else if err != nil {
		signal.Detail = fmt.Sprintf("plain DNS could not resolve %s: %v", name, err)
	} else {
		signal.Detail = fmt.Sprintf("plain DNS returned nothing for %s", name)
	}
	return signal
}
