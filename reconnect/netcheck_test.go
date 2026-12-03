/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package reconnect

import (
	"testing"
	"time"
)

// CheckNetwork talks to the real network, so this only asserts what cannot
// depend on the network's mood: that a verdict comes back at all, that a
// machine with a working uplink is not called offline, that the signals are
// explained, and that the check completes inside a bound that keeps the
// watchdog's five-second tick meaningful even when every signal fails.
//
// It skips rather than fails when this machine has no uplink: a build machine
// or a CI runner without a default route says nothing about whether the code
// is correct.
func TestCheckNetworkOnThisMachine(t *testing.T) {
	uplinks, err := defaultUplinks(0)
	if err != nil {
		t.Skipf("unable to read the routing table: %v", err)
	}
	if len(uplinks) == 0 {
		t.Skip("no uplink with a default route")
	}
	for i, up := range uplinks {
		t.Logf("uplink %d: %s gateway=%s metric=%d", i, up.name, up.gateway, up.metric)
	}
	// The uplinks are tried in the order Windows would use them, which the
	// metric encodes. The tie-breakers below are sanity checks, not exact
	// expectations: metrics are only comparable across interfaces once the
	// interface metric is folded in, which is the point being tested.
	for i := 1; i < len(uplinks); i++ {
		if uplinks[i-1].metric > uplinks[i].metric {
			t.Fatalf("uplinks are not sorted by metric: %d (%s) before %d (%s)",
				uplinks[i-1].metric, uplinks[i-1].name, uplinks[i].metric, uplinks[i].name)
		}
	}

	start := time.Now()
	verdict := CheckNetwork(NetCheckOptions{Mode: NetCheckAll, Timeout: 3 * time.Second})
	elapsed := time.Since(start)
	t.Logf("verdict up=%v mode=%s interface=%q source=%s in %v: %s",
		verdict.Up, verdict.Mode, verdict.Interface, verdict.Source, elapsed, verdict.Detail())
	if len(verdict.Signals) < 4 {
		t.Fatalf("expected the four signals in the verdict, got %d: %v", len(verdict.Signals), verdict.Signals)
	}
	if !verdict.Up {
		t.Skipf("this machine's network does not pass the checks right now: %s", verdict.Detail())
	}
	// Healthy case: every signal answers in well under its timeout, and the
	// whole check must reflect that. Two seconds is still far above the
	// observed ~50-80 ms and low enough to catch a serialised regression,
	// which would spend at least one full timeout per failing probe.
	if elapsed > 2*time.Second {
		t.Fatalf("CheckNetwork took %v with an up network: the signals are probably no longer running concurrently", elapsed)
	}
}

// The slow case: every tcp and dns probe must fail, which is when serialised
// timeouts would multiply. TEST-NET-2/TEST-NET-3 addresses are reserved and
// unroutable, and .invalid is reserved for exactly this kind of name. The
// bound says what one full check may cost with a 3s timeout — tcp pays one
// dial timeout plus the unbound fallback (6.5s), dns one deadline (3.25s),
// the gateway at most a second — and catches a regression to per-target or
// per-resolver serial timeouts, which would push well past it.
func TestCheckNetworkWorstCaseDurationOnThisMachine(t *testing.T) {
	uplinks, err := defaultUplinks(0)
	if err != nil {
		t.Skipf("unable to read the routing table: %v", err)
	}
	if len(uplinks) == 0 {
		t.Skip("no uplink with a default route")
	}
	start := time.Now()
	verdict := CheckNetwork(NetCheckOptions{
		Mode:    NetCheckAll,
		Targets: []string{"198.51.100.1:443", "203.0.113.1:443"},
		DNSName: "nonexistent.invalid",
		Timeout: 3 * time.Second,
	})
	elapsed := time.Since(start)
	t.Logf("all signals failing took %v: %s", elapsed, verdict.Detail())
	if elapsed > 12*time.Second {
		t.Fatalf("CheckNetwork with every signal failing took %v: something is serialising its timeouts", elapsed)
	}
}

// ParseSignalSet is pure logic, so it gets an honest unit test rather than a
// machine-dependent one: the configuration parser on the conf side guarantees
// the same vocabulary, and these two sides have to agree for a stored subset
// to reach the check intact.
func TestParseSignalSet(t *testing.T) {
	for name, want := range map[string]map[string]bool{
		"":                         nil, // empty means every signal
		"  ":                       nil,
		"route":                    {"route": true},
		"tcp, dns":                 {"tcp": true, "dns": true},
		"DNS, Route":               {"dns": true, "route": true},
		"gateway, tcp, route, dns": {"route": true, "gateway": true, "tcp": true, "dns": true},
		"route,route":              {"route": true},
	} {
		got, err := ParseSignalSet(name)
		if err != nil {
			t.Errorf("ParseSignalSet(%q): unexpected error %v", name, err)
			continue
		}
		if len(got) != len(want) {
			t.Errorf("ParseSignalSet(%q): got %v, want %v", name, got, want)
			continue
		}
		for key := range want {
			if !got[key] {
				t.Errorf("ParseSignalSet(%q): missing %q in %v", name, key, got)
			}
		}
	}
	for _, bad := range []string{"wifi", "route, nope", "rout"} {
		if got, err := ParseSignalSet(bad); err == nil {
			t.Errorf("ParseSignalSet(%q): expected an error, got %v", bad, got)
		}
	}
}

// DescribeSignalSet is what the status dialog shows, so the empty value has to
// read as the full list and a subset has to come back in canonical order.
func TestDescribeSignalSet(t *testing.T) {
	equal := func(got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("DescribeSignalSet: got %q, want %q", got, want)
		}
	}
	equal(DescribeSignalSet(""), "route, gateway, tcp, dns")
	equal(DescribeSignalSet("tcp, dns"), "tcp, dns")
	equal(DescribeSignalSet("dns, tcp"), "tcp, dns")
	equal(DescribeSignalSet("dns"), "dns")
	// An unparsable value cannot reach the check, and showing every signal is
	// the honest reading of "this value was never accepted".
	equal(DescribeSignalSet("wifi"), "route, gateway, tcp, dns")
}
