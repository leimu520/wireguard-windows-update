/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package reconnect

import (
	"testing"
	"time"
)

// The ICMP reply is parsed by fixed offsets rather than by a struct, so this
// exercises the offsets against whatever this machine's gateway is.
//
// It skips instead of failing when there is nothing to ping: a build machine or
// a CI runner without a gateway, or a network that filters ICMP to the gateway,
// says nothing about whether the code is correct, and the other signals are
// what the verdict rests on in that case anyway.
func TestPingGatewayOnThisMachine(t *testing.T) {
	uplinks, err := defaultUplinks(0)
	if err != nil {
		t.Skipf("unable to read the routing table: %v", err)
	}
	if len(uplinks) == 0 {
		t.Skip("no uplink with a default route")
	}
	gateway := uplinks[0].gateway
	if !gateway.IsValid() {
		t.Skip("the default route reports no gateway")
	}
	roundTrip, err := pingIPv4(gateway, 2*time.Second)
	if err != nil {
		t.Skipf("gateway %s did not answer ICMP: %v", gateway, err)
	}
	t.Logf("ping %s answered in %v", gateway, roundTrip)
	if roundTrip < 0 || roundTrip > 5*time.Second {
		t.Fatalf("implausible round-trip time %v: the reply offsets are probably wrong", roundTrip)
	}
}
