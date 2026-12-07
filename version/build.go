/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package version

// Build is the build counter that build-amd64.sh injects with
// -ldflags "-X golang.zx2c4.com/wireguard/windows/version.Build=N".
//
// Number stays at the upstream release this fork tracks, and the Windows PE
// loader and Windows Installer only look at the fourth file version field, so
// the counter is what both makes a package overwrite the stock binary of the
// same release and lets a person tell one build of this fork from another.
// It is empty in builds that did not go through that script.
var Build string

// Display is Number with the build counter appended when there is one, which
// is what the About dialog shows.
func Display() string {
	if Build == "" || Build == "0" {
		return Number
	}
	return Number + " (build " + Build + ")"
}
