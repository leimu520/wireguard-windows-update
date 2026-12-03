/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package reconnect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// PlainDNSResolvers are public resolvers this build is willing to ask directly,
// by literal address. They exist because the system resolver is not usable in
// exactly the situation re-resolution is needed: a full-tunnel client keeps the
// DNS configuration pointing into the tunnel while the session is down, so the
// resolver either stalls or answers nothing, and the DoH and ip-api fallbacks
// take hostnames and therefore inherit the same broken lookup.
var PlainDNSResolvers = []string{
	"223.5.5.5:53",
	"223.6.6.6:53",
	"114.114.114.114:53",
	"119.29.29.29:53",
	// One IPv6 resolver, for the uplink that has no IPv4 at all: a query
	// socket bound to a v6 source address cannot reach a v4 resolver, so
	// without this entry the dns signal would be permanently down on such a
	// network. Every resolver is asked at once and the first answer wins, so
	// on an ordinary IPv4 network this entry simply fails alongside the rest
	// and changes nothing.
	"[2400:3200::1]:53",
}

// ResolveOverPlainDNS resolves host by talking DNS to a public resolver over a
// literal address, which makes the lookup independent of the system resolver
// and of any search suffix or DNS policy on the machine.
//
// source, when non-nil, is the local address the query socket is bound to: the
// uplink's own address, so that the query leaves through the physical
// interface instead of being swallowed by the tunnel's default route. Binding
// matters because a public resolver address matches 0.0.0.0/0, which on a
// full-tunnel client with a dead session leads back into the tunnel.
func ResolveOverPlainDNS(host string, source net.IP, timeout time.Duration) ([]string, error) {
	var lastErr error = errors.New("no plain DNS resolver was tried")
	for _, server := range PlainDNSResolvers {
		addresses, err := resolveWithServer(host, source, server, timeout)
		if err == nil && len(addresses) > 0 {
			return addresses, nil
		}
		if err == nil {
			err = errors.New("empty answer")
		}
		lastErr = err
	}
	return nil, lastErr
}

// ResolveOverPlainDNSAny asks every resolver at once and takes the first
// answer. The network check uses it because there the question is "can this
// machine resolve anything at all", and one slow or blocked resolver must not
// hold the verdict hostage: the worst case is one timeout instead of the sum of
// four.
func ResolveOverPlainDNSAny(host string, source net.IP, timeout time.Duration) ([]string, error) {
	type answer struct {
		addresses []string
		err       error
	}
	results := make(chan answer, len(PlainDNSResolvers))
	for _, server := range PlainDNSResolvers {
		server := server
		go func() {
			addresses, err := resolveWithServer(host, source, server, timeout)
			results <- answer{addresses, err}
		}()
	}
	var lastErr error = errors.New("no plain DNS resolver was tried")
	// One deadline for the whole call. A fresh timer per iteration would let the
	// worst case grow to len(resolvers) × timeout, which is the one thing this
	// parallel variant exists to avoid.
	deadline := time.After(timeout + 250*time.Millisecond)
	for range PlainDNSResolvers {
		select {
		case result := <-results:
			if result.err == nil && len(result.addresses) > 0 {
				return result.addresses, nil
			}
			if result.err != nil {
				lastErr = result.err
			} else {
				lastErr = errors.New("empty answer")
			}
		case <-deadline:
			return nil, fmt.Errorf("no resolver answered within %v", timeout)
		}
	}
	return nil, lastErr
}

// resolveWithServer asks exactly one resolver, over a socket bound to source.
func resolveWithServer(host string, source net.IP, server string, timeout time.Duration) ([]string, error) {
	resolver := &net.Resolver{
		PreferGo: true,
		// One server per attempt: a resolver that silently drops the query
		// must not be papered over by the Go resolver retrying elsewhere.
		StrictErrors: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := net.Dialer{Timeout: timeout}
			if source != nil {
				if strings.HasPrefix(network, "tcp") {
					dialer.LocalAddr = &net.TCPAddr{IP: source}
				} else {
					dialer.LocalAddr = &net.UDPAddr{IP: source}
				}
			}
			return dialer.DialContext(ctx, network, server)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addresses, err := resolver.LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, errors.New("empty answer")
	}
	return sortAddresses(addresses), nil
}

// sortAddresses puts IPv4 first, the same order the system resolver helper
// uses, so that a caller picking "some address other than the current one"
// sees the same preference no matter which resolver answered.
func sortAddresses(addresses []string) []string {
	v4 := make([]string, 0, len(addresses))
	v6 := make([]string, 0, len(addresses))
	seen := make(map[string]bool, len(addresses))
	for _, address := range addresses {
		if seen[address] {
			continue
		}
		seen[address] = true
		if parsed, err := netip.ParseAddr(address); err == nil && parsed.Is4() {
			v4 = append(v4, address)
		} else {
			v6 = append(v6, address)
		}
	}
	return append(v4, v6...)
}
