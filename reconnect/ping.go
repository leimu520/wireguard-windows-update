/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package reconnect

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A single ICMP echo, used by the gateway signal of CheckNetwork.
//
// It goes through IcmpSendEcho rather than a raw socket on purpose: raw sockets
// need administrator rights, and this code runs inside the tunnel service after
// it has dropped all privileges. IcmpSendEcho is the supported way to send an
// echo from an ordinary process.
//
// The target is the interface's own default gateway, not a public address.
// That choice removes the routing problem entirely: the gateway sits on the
// interface's on-link subnet, whose route is more specific than any
// 0.0.0.0/0, so the echo cannot be swallowed by the tunnel's dead default
// route the way a public address would be. It also makes the signal answer a
// different question from the other two — "is the local link alive" rather than
// "is the internet reachable" — which is what makes it worth having alongside
// them: a machine whose gateway does not answer but whose traffic still flows
// (ICMP filtered somewhere) is not offline, and in the default `all` mode that
// is exactly how it is treated.

var (
	iphlpapiDLL         = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = iphlpapiDLL.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = iphlpapiDLL.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = iphlpapiDLL.NewProc("IcmpSendEcho")
)

// Status IP_SUCCESS from ipexport.h; every other status is a failure.
const icmpSuccess = 0

// pingIPv4 sends one echo and reports the round-trip time. The reply buffer is
// deliberately a plain byte array: ICMP_ECHO_REPLY is documented with an IPAddr,
// a status, a round-trip time, a data size, a data pointer and options, and the
// two fields that matter here are at fixed offsets from the start.
func pingIPv4(destination netip.Addr, timeout time.Duration) (time.Duration, error) {
	if !destination.Is4() {
		return 0, fmt.Errorf("%s is not an IPv4 address", destination)
	}
	handle, _, callErr := procIcmpCreateFile.Call()
	if handle == 0 || handle == uintptr(windows.InvalidHandle) {
		return 0, fmt.Errorf("unable to open an ICMP handle: %v", callErr)
	}
	defer procIcmpCloseHandle.Call(handle)

	var request [8]byte
	copy(request[:], "wgwatch!")
	var reply [128]byte

	// IPAddr is a DWORD that carries the address in network byte order, so the
	// four bytes have to be read back with the same endianness the machine
	// uses to lay them out in memory.
	address := destination.As4()
	destinationDword := binary.LittleEndian.Uint32(address[:])

	start := time.Now()
	sent, _, sendErr := procIcmpSendEcho.Call(
		handle,
		uintptr(destinationDword),
		uintptr(unsafe.Pointer(&request[0])),
		uintptr(len(request)),
		0,
		uintptr(unsafe.Pointer(&reply[0])),
		uintptr(len(reply)),
		uintptr(timeout.Milliseconds()),
	)
	if sent == 0 {
		return 0, fmt.Errorf("no echo reply from %s: %v", destination, sendErr)
	}
	status := binary.LittleEndian.Uint32(reply[4:8])
	if status != icmpSuccess {
		return 0, fmt.Errorf("echo to %s failed with ICMP status %d", destination, status)
	}
	roundTrip := time.Duration(binary.LittleEndian.Uint32(reply[8:12])) * time.Millisecond
	if roundTrip == 0 {
		roundTrip = time.Since(start)
	}
	return roundTrip, nil
}
