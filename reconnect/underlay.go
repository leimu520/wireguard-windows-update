/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package reconnect

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// The primitives behind the route and tcp signals of CheckNetwork: which
// interfaces hold a default route, and whether one of them can actually reach a
// literal address.
//
// Both exist in this shape because of the tunnel's own routing. A full-tunnel
// client installs an on-link 0.0.0.0/0 on its adapter with metric 0, so while
// the session is down the routing table still looks like the machine has a
// default route, and any probe sent by the ordinary route lookup disappears
// into a dead tunnel. The interface list is therefore read from the routes that
// have a real next hop, and the probe binds the socket to that interface's own
// address: under the strong host model Windows then selects the route that fits
// the bound source, so the probe leaves through the interface it was aimed at.

type uplink struct {
	name    string
	source4 net.IP
	source6 net.IP
	// metric is the effective metric of the default route that produced this
	// candidate: the route's own metric plus the metric of the interface
	// carrying it, which is what Windows actually compares. The list is sorted
	// by it, so that the interface Windows would really use is tried first and
	// its address is the one the callers bind their probes to.
	metric uint32
	// gateway is the next hop of the interface's default route, which is what
	// the gateway signal pings. It is on-link, so an echo to it cannot be
	// routed into the tunnel.
	gateway netip.Addr
}

// defaultUplinks lists the interfaces that hold a default route, together with
// the source addresses a probe can bind to.
func defaultUplinks(exclude winipcfg.LUID) ([]uplink, error) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	type candidate struct {
		gateway netip.Addr
		metric  uint32
	}
	wanted := make(map[winipcfg.LUID]candidate)
	for i := range routes {
		route := &routes[i]
		if route.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		// A zero next hop marks an on-link route, which is what the tunnel's
		// own AllowedIPs produce: it is not an uplink and probing through it
		// is exactly the mistake this check exists to avoid.
		nextHop := route.NextHop.Addr()
		if nextHop.IsUnspecified() {
			continue
		}
		if route.InterfaceLUID == 0 || route.InterfaceLUID == exclude {
			continue
		}
		// Several default routes can point at one interface; the lowest metric
		// is the one Windows would use, and its gateway is the one to ping.
		if current, found := wanted[route.InterfaceLUID]; !found || route.Metric < current.metric {
			wanted[route.InterfaceLUID] = candidate{gateway: nextHop, metric: route.Metric}
		}
	}
	if len(wanted) == 0 {
		return nil, nil
	}
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagSkipAnycast|winipcfg.GAAFlagSkipMulticast|winipcfg.GAAFlagSkipDNSServer)
	if err != nil {
		return nil, err
	}
	var uplinks []uplink
	for _, adapter := range adapters {
		chosen, isWanted := wanted[adapter.LUID]
		if !isWanted {
			continue
		}
		if adapter.OperStatus != winipcfg.IfOperStatusUp || adapter.IfType == winipcfg.IfTypeSoftwareLoopback {
			continue
		}
		up := uplink{name: adapter.FriendlyName(), gateway: chosen.gateway, metric: chosen.metric}
		// The route metric is only half of what Windows compares when several
		// interfaces hold a default route: the effective metric is the
		// interface's own metric added to the route's. The IPv4 interface
		// metric is the one read here because the endpoint resolution these
		// candidates serve prefers IPv4; when the read fails, the route metric
		// alone still produces a usable order.
		if row, err := adapter.LUID.IPInterface(windows.AF_INET); err == nil {
			up.metric += row.Metric
		}
		for address := adapter.FirstUnicastAddress; address != nil; address = address.Next {
			ip := address.Address.IP()
			if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				if up.source4 == nil {
					up.source4 = v4
				}
			} else if up.source6 == nil {
				up.source6 = ip
			}
		}
		if up.source4 == nil && up.source6 == nil {
			continue
		}
		uplinks = append(uplinks, up)
	}
	// Arbitrary order would make "the first uplink" a different interface on
	// every call, which matters for the address the probes bind to.
	sort.SliceStable(uplinks, func(i, j int) bool { return uplinks[i].metric < uplinks[j].metric })
	return uplinks, nil
}

// probeTargets tries every target through one interface at once and stops at
// the first answer. Dialling them together rather than in turn matters for the
// only case where this is slow: when the interface is up but nothing answers,
// serial attempts cost one timeout per target, which is the difference between
// a verdict in three seconds and one in fifteen.
//
// Targets may be host:port, or a bare address that is taken to mean port 443.
func probeTargets(up uplink, targets []string, timeout time.Duration) (bool, string) {
	type result struct {
		ok     bool
		detail string
	}
	results := make(chan result, len(targets))
	pending := 0
	for _, target := range targets {
		address := normalizeTarget(target)
		source := up.source4
		if host, _, err := net.SplitHostPort(address); err == nil {
			if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
				source = up.source6
			}
		}
		if source == nil {
			continue
		}
		pending++
		go func(address string, source net.IP) {
			dialer := net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{IP: source}}
			conn, err := dialer.Dial("tcp", address)
			if err != nil {
				results <- result{false, fmt.Sprintf("%s: %v", address, err)}
				return
			}
			conn.Close()
			results <- result{true, fmt.Sprintf("reached %s through %s from %s", address, up.name, source)}
		}(address, source)
	}
	var failures []string
	deadline := time.After(timeout + 500*time.Millisecond)
	for remaining := pending; remaining > 0; remaining-- {
		select {
		case answer := <-results:
			if answer.ok {
				return true, answer.detail
			}
			failures = append(failures, answer.detail)
		case <-deadline:
			remaining = 0
		}
	}
	// Binding the source address is the reliable way to stay off the tunnel,
	// but it is refused in a few configurations (a source address that went
	// away between the two calls, for one). An unbound attempt can only ever
	// turn a "down" into an "up", which is the safer direction to be wrong in.
	if len(targets) > 0 {
		dialer := net.Dialer{Timeout: timeout}
		if conn, err := dialer.Dial("tcp", normalizeTarget(targets[0])); err == nil {
			conn.Close()
			return true, fmt.Sprintf("reached %s through %s without binding a source address", normalizeTarget(targets[0]), up.name)
		} else {
			failures = append(failures, fmt.Sprintf("unbound %s: %v", normalizeTarget(targets[0]), err))
		}
	}
	if len(failures) == 0 {
		return false, fmt.Sprintf("%s has no address of a family the targets use", up.name)
	}
	return false, fmt.Sprintf("%s holds a default route but reached none of %d targets: %s", up.name, len(failures), strings.Join(failures, "; "))
}

func normalizeTarget(target string) string {
	if _, _, err := net.SplitHostPort(target); err == nil {
		return target
	}
	if ip := net.ParseIP(target); ip != nil {
		if ip.To4() != nil {
			return target + ":443"
		}
		return "[" + target + "]:443"
	}
	return target + ":443"
}
