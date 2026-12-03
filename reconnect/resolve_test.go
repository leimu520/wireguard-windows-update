/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package reconnect

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// The whole point of the bypass resolvers is that they can be reached without
// asking DNS, so anything that needs a name in this list is a bug: it would
// deadlock in exactly the situation the list exists for.
func TestPlainDNSResolversUseLiteralAddresses(t *testing.T) {
	if len(PlainDNSResolvers) == 0 {
		t.Fatal("no bypass resolver configured")
	}
	for _, server := range PlainDNSResolvers {
		host, port, err := net.SplitHostPort(server)
		if err != nil {
			t.Fatalf("%q is not host:port: %v", server, err)
		}
		if _, err := netip.ParseAddr(host); err != nil {
			t.Fatalf("%q is addressed by name, which would need the resolver it is meant to replace", server)
		}
		if port != "53" {
			t.Fatalf("%q does not use port 53", server)
		}
	}
}

func TestSortAddressesPrefersIPv4AndDeduplicates(t *testing.T) {
	got := sortAddresses([]string{
		"2400:3200::1",
		"1.2.3.4",
		"2001:db8::1",
		"1.2.3.4",
		"5.6.7.8",
	})
	want := []string{"1.2.3.4", "5.6.7.8", "2400:3200::1", "2001:db8::1"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

// With the check switched off the watchdog must behave exactly as it did before
// the check existed: no probing, and a verdict that never holds it back.
func TestNetCheckOffNeverBlocksRecovery(t *testing.T) {
	start := time.Now()
	verdict := CheckNetwork(NetCheckOptions{Mode: "off"})
	if !verdict.Up {
		t.Fatal("the off mode must never report the network as gone")
	}
	if len(verdict.Signals) != 1 || verdict.Signals[0].Name != "check" {
		t.Fatalf("expected a single explanatory signal, got %v", verdict.Signals)
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("the off mode must not probe anything, took %v", elapsed)
	}
}

func TestParseNetCheckModeDefaults(t *testing.T) {
	for input, want := range map[string]string{
		"":         NetCheckAll,
		"all":      NetCheckAll,
		"ALL":      NetCheckAll,
		" any ":    NetCheckAny,
		"off":      NetCheckOff,
		"nonsense": NetCheckAll,
	} {
		if got := ParseNetCheckMode(input); got != want {
			t.Errorf("ParseNetCheckMode(%q) = %q, want %q", input, got, want)
		}
	}
	if !NetCheckEnabled("") || !NetCheckEnabled("all") || NetCheckEnabled("off") {
		t.Error("NetCheckEnabled disagrees with the documented default")
	}
}
