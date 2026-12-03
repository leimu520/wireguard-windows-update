/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package tunnel

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/windows/conf"
	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/reconnect"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// This file implements runtime endpoint re-resolution, which WireGuard itself
// has no equivalent of. A peer whose Endpoint is a hostname is resolved exactly
// once, while the tunnel is being brought up, and the resulting address is then
// baked into the driver configuration; the session keeps trying that address
// forever. If the far end is on a dynamic public address what changes is the A
// record, not our configuration, so nothing on our side ever notices, and the
// tunnel stays down until somebody touches it by hand.
//
// The watchdog below closes that gap: it keeps asking whether the tunnel is
// actually carrying traffic, and when it is not, it re-resolves the endpoint
// hostname, pushes the address back into the driver and lets the session
// handshake again.
//
// Detection has two modes:
//
//   - With ReconnectProbe set, the watchdog probes that host:port inside the
//     tunnel, over HTTP by default and over TCP when ReconnectMethod says so.
//     That is the direct question "does the tunnel still pass traffic", and it
//     is what the reference script does.
//   - Without it, the watchdog uses the age of the peer's last handshake. This
//     needs PersistentKeepalive to be set on the peer, because a session that
//     is carrying nothing does not handshake on its own; the watchdog says so
//     in the log instead of reporting a healthy idle tunnel as dead.
//
// The interval, the per-probe timeout and how many failures in a row are needed
// before acting all come from the configuration, and the probe itself lives in
// the reconnect package so that the tunnel service and the user interface
// measure the same thing the same way.
//
// One more dimension matters on a client that a router does not have: the
// machine's own uplink comes and goes. Detection above therefore asks two
// questions rather than one — "is the tunnel carrying traffic" and "is there a
// network to carry it over" — because while the answer to the second is no,
// there is nothing the recovery ladder can do except burn its rungs, and there
// is one thing it must not do: a full-tunnel client whose session is down also
// has no working DNS, since the interface keeps the resolver configuration and
// the default route that the dead session no longer serves. Names then cannot
// be resolved — including the endpoint hostname that would restore the tunnel,
// and including the names of the resolvers kept as fallbacks — so the outages
// that take longest to repair are the ones that look least like a tunnel fault
// and most like a machine with no network. reconnect.CheckUnderlay answers that
// question without DNS, and the resumption of the uplink is handled as its own
// event: the interface is re-asserted from the ground up, not just the peer.
const (
	// reconnectStartupGrace is how long the watchdog waits before trusting its
	// own verdict, so that the first handshake is not mistaken for a dead
	// tunnel.
	reconnectStartupGrace = 30 * time.Second
	// reconnectMinBackoff and reconnectMaxBackoff bound the delay between
	// recovery attempts while the tunnel stays down. The ceiling is deliberately
	// short: the thing being waited for is a DNS record that some resolver has
	// not let go of yet, and the record is normally updated within a few
	// minutes, so retrying every minute means the new address is picked up
	// within a minute of it existing instead of within five. Retrying this
	// often costs nothing while the tunnel is down, which is the only time it
	// happens: the writes are idempotent and the address being re-applied is
	// the one that is already in the configuration.
	reconnectMinBackoff = 15 * time.Second
	reconnectMaxBackoff = 60 * time.Second
	// reconnectPortRotateAfter is the attempt number the watchdog starts
	// rotating the listen port from. Rebuilding the peer twice with the same
	// five-tuple has already failed by then, which is the situation where the
	// path itself has wedged on that tuple: a stateful middlebox between here
	// and the endpoint holds a dead mapping for (local address, listen port,
	// remote endpoint) and answers nothing, while the very retry traffic that
	// is trying to fix the tunnel keeps that poisoned mapping alive. A fresh
	// source port creates a fresh mapping, which is what repaired tunnels on
	// the reference deployments of this same feature. The client is the
	// handshake initiator, so the far end roams to whatever port the packets
	// come from and nothing on the server side needs to change.
	reconnectPortRotateAfter = 3
	// reconnectSilenceAfter and reconnectSilenceWindow define the last rung,
	// the Windows translation of what rebooting a machine buys on the path.
	// Port rotation escapes a single dead mapping, but if several fresh ports
	// all fail the same way, something on the path is wedged more broadly
	// (an over-eager connection tracker, a per-host UDP state table). While
	// the client keeps sending handshakes, that state never gets a chance to
	// expire: the retry traffic is exactly what keeps it alive. This rung
	// takes the peers away entirely, so nothing leaves the UDP socket for
	// reconnectSilenceWindow — comfortably longer than the 30 to 120 seconds
	// consumer firewalls and NATs hold UDP state for — and then rebuilds the
	// session on a fresh port. It is what the shutdown-to-boot gap did by
	// accident on the day this feature was designed from a live outage.
	reconnectSilenceAfter  = 6
	reconnectSilenceWindow = 120 * time.Second
	// reconnectHTTPTimeout bounds one DNS-over-HTTPS or webhook request.
	reconnectHTTPTimeout = 5 * time.Second
	// reconnectUnderlayTimeout bounds one uplink probe, which is a single TCP
	// connection attempt to a literal address.
	reconnectUnderlayTimeout = 3 * time.Second
	// reconnectUnderlayPoll is how often the uplink is re-checked while it is
	// known to be gone. That number is the delay between the network coming
	// back and the tunnel being rebuilt, so it is deliberately short; it is
	// also the only thing the watchdog does while offline, so it costs
	// nothing.
	reconnectUnderlayPoll = 5 * time.Second
	// reconnectOfflineBlindInterval is the escape hatch for a wrong verdict. If
	// the uplink probe cannot reach any of its targets while the machine is in
	// fact online — a firewall that drops the probe addresses, a path that only
	// allows one resolver — the watchdog would otherwise sit in the offline
	// state forever and switch its own self-healing off. So a completely
	// ordinary recovery attempt is made at this cadence even while offline: it
	// usually fails and costs a lookup, but it means a mistaken verdict delays
	// recovery by minutes instead of cancelling it.
	reconnectOfflineBlindInterval = 5 * time.Minute
)

// configMutationLock serialises writes to a live conf.Config. The same config
// is read by the interface watcher from a Windows notification callback, which
// calls ToDriverConfiguration and SetConfiguration on the adapter, so a
// recovered endpoint must not be written underneath that read.
var configMutationLock sync.Mutex

type reconnectPeerState struct {
	publicKey           conf.Key
	endpointHost        string
	hasEndpoint         bool
	persistentKeepalive uint16
	lastHandshake       time.Time
}

// snapshotEndpointHostnames records the endpoint hostname of every peer before
// conf.Config.ResolveEndpoints replaces it with the address it resolved to.
// Without this snapshot the original name is gone after startup and there is
// nothing left to re-resolve.
func snapshotEndpointHostnames(config *conf.Config) map[conf.Key]string {
	hosts := make(map[conf.Key]string, len(config.Peers))
	for i := range config.Peers {
		peer := &config.Peers[i]
		if peer.Endpoint.IsEmpty() {
			continue
		}
		if _, err := netip.ParseAddr(peer.Endpoint.Host); err == nil {
			// A literal address has nothing to re-resolve.
			continue
		}
		hosts[peer.PublicKey] = peer.Endpoint.Host
	}
	return hosts
}

// readReconnectPeerStates reads the live configuration back out of the driver,
// which is the only place that knows what the session is really doing.
func readReconnectPeerStates(adapter *driver.Adapter) ([]reconnectPeerState, error) {
	interfaze, err := adapter.Configuration()
	if err != nil {
		return nil, err
	}
	states := make([]reconnectPeerState, 0, interfaze.PeerCount)
	var peer *driver.Peer
	for i := uint32(0); i < interfaze.PeerCount; i++ {
		if peer == nil {
			peer = interfaze.FirstPeer()
		} else {
			peer = peer.NextPeer()
		}
		state := reconnectPeerState{publicKey: conf.Key(peer.PublicKey)}
		if peer.Flags&driver.PeerHasEndpoint != 0 {
			state.hasEndpoint = true
			state.endpointHost = peer.Endpoint.Addr().String()
		}
		if peer.Flags&driver.PeerHasPersistentKeepalive != 0 {
			state.persistentKeepalive = peer.PersistentKeepalive
		}
		if peer.LastHandshake != 0 {
			// The driver reports the handshake as a FILETIME.
			state.lastHandshake = time.Unix(0, int64((peer.LastHandshake-116444736000000000)*100))
		}
		states = append(states, state)
	}
	return states, nil
}

type reconnectWatcher struct {
	adapter *driver.Adapter
	config  *conf.Config
	hosts   map[conf.Key]string
	// luid identifies the tunnel's own adapter, so that the uplink check can
	// tell the tunnel apart from the interface that actually carries packets.
	luid winipcfg.LUID
	// reassert re-applies everything about the interface below the peer layer:
	// addresses, routes, metric, MTU and DNS, plus the adapter state. The
	// recovery ladder on its own only ever rewrites peer configuration, which
	// cannot repair an interface whose addresses or routes were taken away
	// while the machine had no network.
	reassert func() error

	// upstream is the local address of the interface that currently reaches
	// the internet. Lookups and probes bind to it so that they leave through
	// that interface instead of being swallowed by the tunnel's default route,
	// which is dead exactly when those lookups matter.
	upstream net.IP

	// netMode, netTargets and netSignals come from ReconnectNetCheck,
	// ReconnectNetCheckTargets and ReconnectNetCheckSignals and decide how the
	// machine's own network is judged. The judgement is immediate: there is no
	// strike counter, because every signal that would contribute to one has
	// already been combined into the verdict, and waiting for a second round
	// only delays the one thing that helps while offline, which is standing
	// still.
	netMode    string
	netTargets []string
	netSignals string

	probeTarget string
	method      reconnect.Method
	interval    time.Duration
	timeout     time.Duration
	threshold   int

	stopOnce sync.Once
	stop     chan struct{}
	done     chan struct{}
	started  bool

	warnedNoKeepalive bool
}

// newReconnectWatcher returns a watchdog for whichever peers of config have a
// hostname endpoint, or nil when there is nothing to watch. reassert may be nil,
// in which case a network that comes back only gets the peer-level rebuild.
func newReconnectWatcher(adapter *driver.Adapter, config *conf.Config, hosts map[conf.Key]string, luid winipcfg.LUID, reassert func() error) *reconnectWatcher {
	if adapter == nil || config == nil || len(hosts) == 0 {
		return nil
	}
	watcher := &reconnectWatcher{
		adapter:     adapter,
		config:      config,
		hosts:       hosts,
		luid:        luid,
		reassert:    reassert,
		netMode:     reconnect.ParseNetCheckMode(config.Interface.ReconnectNetCheck),
		netTargets:  parseNetCheckTargets(config.Interface.ReconnectNetCheckTargets),
		netSignals:  config.Interface.ReconnectNetCheckSignals,
		probeTarget: strings.TrimSpace(config.Interface.ReconnectProbe),
		method:      reconnect.ParseMethod(config.Interface.ReconnectMethod),
		interval:    reconnect.Interval(config.Interface.ReconnectInterval),
		timeout:     reconnect.Timeout(config.Interface.ReconnectTimeout),
		threshold:   reconnect.Threshold(config.Interface.ReconnectThreshold),
		stop:        make(chan struct{}),
		done:        make(chan struct{}),
	}
	// A probe that is allowed to outlast the interval would keep the loop
	// permanently busy, so cap it rather than letting a typo do that.
	if watcher.timeout > watcher.interval {
		journalf("Auto-reconnect: probe timeout reduced from %v to the probe interval of %v", watcher.timeout, watcher.interval)
		watcher.timeout = watcher.interval
	}
	return watcher
}

// checkNetwork asks whether the machine has a network at all, in the way the
// configuration asked for. It is the only place the watchdog asks, so the mode
// and the targets are applied consistently.
func (rw *reconnectWatcher) checkNetwork() reconnect.NetVerdict {
	return reconnect.CheckNetwork(reconnect.NetCheckOptions{
		Exclude:   rw.luid,
		Mode:      rw.netMode,
		Targets:   rw.netTargets,
		Signals:   rw.netSignals,
		Timeout:   reconnectUnderlayTimeout,
		Interrupt: rw.stop,
	})
}

// parseNetCheckTargets splits the configured target list. Empty means "use the
// built-in set", which is what an empty configuration key produces.
func parseNetCheckTargets(list string) []string {
	var targets []string
	for _, target := range strings.Split(list, ",") {
		if target = strings.TrimSpace(target); target != "" {
			targets = append(targets, target)
		}
	}
	return targets
}

func (rw *reconnectWatcher) Start() {
	names := make([]string, 0, len(rw.hosts))
	for i := range rw.config.Peers {
		if name, ok := rw.hosts[rw.config.Peers[i].PublicKey]; ok {
			names = append(names, name)
		}
	}
	if rw.netMode == reconnect.NetCheckOff {
		journalf("Auto-reconnect: the network check is switched off, so every recovery attempt is made even while the machine has no network")
	} else {
		journalf("Auto-reconnect: the machine's own network is checked before acting, judged as %q: routing table, gateway ping, TCP and DNS", rw.netMode)
	}
	if rw.probeTarget != "" {
		journalf("Auto-reconnect: watching %s, probing %s over %s every %v (timeout %v, %d failures in a row before acting)",
			strings.Join(names, ", "), rw.probeTarget, rw.method, rw.interval, rw.timeout, rw.threshold)
	} else {
		journalf("Auto-reconnect: watching %s, judging by handshake age every %v (%d failures in a row before acting)",
			strings.Join(names, ", "), rw.interval, rw.threshold)
	}
	rw.started = true
	go rw.run()
}

// Stop is safe to call whether or not Start ever was: the tunnel service calls
// it from a deferred cleanup that also covers paths which return before the
// watchdog is started, and waiting on a goroutine that does not exist would
// hang the service shutdown.
func (rw *reconnectWatcher) Stop() {
	if !rw.started {
		return
	}
	rw.stopOnce.Do(func() {
		close(rw.stop)
	})
	<-rw.done
}

func (rw *reconnectWatcher) run() {
	defer close(rw.done)

	startedAt := time.Now()
	streak := 0
	attempts := 0
	backoff := reconnectMinBackoff
	var lastAttempt time.Time
	var downAt time.Time
	// awaitingOutcome is set after a recovery attempt and cleared on the next
	// check. A re-apply that reports success only means the write went through;
	// whether the tunnel actually came back is decided by that next check, so
	// the backoff grows on that evidence rather than on the write's return
	// value.
	awaitingOutcome := false
	// downNotified marks that the current outage has already been announced, so
	// that a long one sends a single DOWN notification and keeps one start time.
	downNotified := false
	// silenceUntil holds the deadline of the quiet window while one is in
	// progress. Non-zero means the peers have been stripped and the watchdog
	// deliberately sends nothing until the deadline passes.
	var silenceUntil time.Time
	lastSilenceAttempt := 0
	// underlayDownSince is non-zero while the machine has no working uplink.
	// During that time nothing is done to the tunnel: the only thing an
	// attempt could achieve is to burn through the escalation ladder against a
	// path that does not exist, and the quiet window would strip the peers just
	// in time for the network to come back.
	var underlayDownSince time.Time
	var lastUnderlayCheck time.Time
	// lastBlindAttempt paces the blind recovery attempt described at
	// reconnectOfflineBlindInterval.
	var lastBlindAttempt time.Time
	// pendingRebuild marks that the next attempt must be the full one: the
	// interface re-asserted from the ground up as well as the peer rebuilt on a
	// fresh source port. It is set by the network coming back, which is the one
	// event that invalidates everything the ladder assumes about the interface.
	pendingRebuild := false

	// How long the tunnel has been down, for the same reason the reference
	// script reports a duration: it is the number you look at afterwards.
	sinceDown := func() string {
		if downAt.IsZero() {
			return "unknown"
		}
		return time.Since(downAt).Round(time.Second).String()
	}

	ticker := time.NewTicker(rw.interval)
	defer ticker.Stop()

	for {
		select {
		case <-rw.stop:
			journalf("Auto-reconnect: stopping watchdog")
			return
		case <-ticker.C:
		}

		// The network is asked about at most once per tick. Both the offline
		// branch and the branch that acts on the tunnel want the answer, and on
		// the tick where the network returns they want it in the same breath:
		// asking twice would double the delay before the tunnel is rebuilt, and
		// the second answer could disagree with the first for no useful reason.
		var cachedVerdict *reconnect.NetVerdict
		network := func() reconnect.NetVerdict {
			if cachedVerdict != nil {
				return *cachedVerdict
			}
			verdict := rw.checkNetwork()
			lastUnderlayCheck = time.Now()
			cachedVerdict = &verdict
			return verdict
		}

		if time.Since(startedAt) < reconnectStartupGrace {
			continue
		}

		states, healthy, detail := rw.inspect()
		if healthy {
			if silenceUntil.IsZero() {
				// The tunnel reports healthy while an offline pause is on the
				// books, which means the offline branch never saw the network
				// come back: either its verdict was wrong, or the network
				// returned and the tunnel recovered on its own between checks.
				// Announce the end of the pause anyway — a NETWORK-DOWN that
				// was sent must not be left without its pair, or the journal
				// and the webhook show a hold that never ended.
				if !underlayDownSince.IsZero() {
					pause := time.Since(underlayDownSince).Round(time.Second)
					journalf("Auto-reconnect: the tunnel is healthy again %v after the network was judged down, so the offline pause ends here", pause)
					postWebhook(rw.config, "NETWORK BACK", fmt.Sprintf("Network was considered down for %s\nThe tunnel recovered without the offline branch seeing the network return", pause))
					journalEvent("NETWORK-BACK", "down_for", describeSeconds(time.Since(underlayDownSince)), "reason", "the tunnel recovered on its own")
				}
				// Keyed off the announcement rather than off the counter: an
				// outage that went through the offline state, or through the
				// rebuild that follows it, resets the counter, and the operator
				// who was told DOWN still needs to be told RECOVERED.
				if downNotified {
					journalf("Auto-reconnect: the tunnel is carrying traffic again after %s down", sinceDown())
					postWebhook(rw.config, "RECOVERED", fmt.Sprintf("Fail Count: %d\nDuration: %s\nDetail: %s", streak, sinceDown(), detail))
					journalEvent("RECOVERED", "down_for", sinceDown(), "detail", detail)
				}
				streak = 0
				attempts = 0
				// lastSilenceAttempt must be reset along with attempts, or the
				// quiet window of a later outage would not open until attempt
				// lastSilenceAttempt + reconnectSilenceAfter of that outage —
				// a threshold that keeps drifting further out with every
				// outage that used the window.
				lastSilenceAttempt = 0
				backoff = reconnectMinBackoff
				awaitingOutcome = false
				downNotified = false
				downAt = time.Time{}
				underlayDownSince = time.Time{}
				pendingRebuild = false
				continue
			}
			// A quiet window is open, which means the driver currently holds
			// no peers at all, so this "healthy" verdict is an artifact of
			// inspecting an empty configuration — there is no handshake age
			// to be stale and no session to carry probe traffic. Treat it as
			// still down and let the window logic below decide when to
			// rebuild; skipping this would reset the recovery bookkeeping and
			// leave the tunnel peerless forever. The window-opening log
			// already explains this, so it is not repeated on every check.
		}

		// The tunnel is still down, so an attempt made before this check did not
		// help. Grow the backoff here: this is the only point where that is
		// known, and doing it in recover()'s caller would mean reacting to the
		// write succeeding rather than to the tunnel recovering.
		if awaitingOutcome {
			awaitingOutcome = false
			backoff *= 2
			if backoff > reconnectMaxBackoff {
				backoff = reconnectMaxBackoff
			}
		}

		streak++
		if streak < rw.threshold {
			journalf("Auto-reconnect: tunnel looks unhealthy (%d/%d): %s", streak, rw.threshold, detail)
			continue
		}
		if streak == rw.threshold {
			journalf("Auto-reconnect: tunnel is down: %s", detail)
			// streak restarts after every attempt, so this branch is reached
			// again and again during one outage. Only the first one is the
			// state change, and only it should set the clock the reported
			// duration is measured from and send a DOWN notification, or a long
			// outage would both restart its own duration and repeat the alert.
			if !downNotified {
				downNotified = true
				downAt = time.Now()
				postWebhook(rw.config, "DOWN", fmt.Sprintf("Fail Count: %d\nDetail: %s\nAction: Re-resolving endpoint and reconnecting", streak, detail))
				journalEvent("DOWN", "after", fmt.Sprintf("%d failed checks", streak), "detail", detail)
			}
		}
		// While a quiet window is open the watchdog deliberately does nothing:
		// no lookups, no writes, no handshake traffic from the driver. The
		// point of the window is that the path's state for the dead tuple
		// expires in the absence of traffic, and every packet sent during it
		// would cancel exactly that expiry.
		if !silenceUntil.IsZero() {
			if time.Now().Before(silenceUntil) {
				continue
			}
			silenceUntil = time.Time{}
			journalf("Auto-reconnect: the silence window is over, rebuilding the session on a fresh source port")
		}

		// While the uplink is known to be gone, the only useful thing to do is
		// watch for it to come back, so that check is not gated by the attempt
		// backoff: the number that matters is the delay between the network
		// returning and the tunnel being rebuilt, not how patient the ladder is
		// with a tunnel that cannot possibly work.
		if !underlayDownSince.IsZero() {
			if time.Since(lastUnderlayCheck) < reconnectUnderlayPoll {
				continue
			}
			verdict := network()
			if !verdict.Up {
				// The escape hatch: a verdict can be wrong (a firewall that
				// drops the probe addresses, a network that only answers its own
				// resolver), and being wrong must not mean self-healing is
				// switched off until somebody notices. A blind attempt costs one
				// failed lookup every few minutes.
				if time.Since(underlayDownSince) >= reconnectOfflineBlindInterval && time.Since(lastBlindAttempt) >= reconnectOfflineBlindInterval {
					lastBlindAttempt = time.Now()
					ok, report := rw.recover(states, false, false, false)
					if ok {
						journalf("Auto-reconnect: applied an ordinary recovery while the uplink still looks down, in case the probe is what is wrong: %s", report)
						streak = 0
					} else {
						journalf("Auto-reconnect: the blind recovery attempt made while the uplink looks down failed as expected: %s", report)
					}
				}
				continue
			}
			journalf("Auto-reconnect: the network is back after %s (%s); rebuilding the tunnel from the interface up",
				time.Since(underlayDownSince).Round(time.Second), verdict.Detail())
			postWebhook(rw.config, "NETWORK BACK", fmt.Sprintf("Network was down for %s\n%s\nAction: re-asserting the interface configuration and rebuilding the tunnel",
				time.Since(underlayDownSince).Round(time.Second), verdict.Detail()))
			journalEvent("NETWORK-BACK", "down_for", describeSeconds(time.Since(underlayDownSince)), "verdict", verdict.Detail())
			rw.upstream = verdict.Source
			underlayDownSince = time.Time{}
			// The outage that just ended belonged to the network, not to the
			// tunnel, so the ladder starts over: there is no reason to make a
			// tunnel that has not been reachable for an hour start at the
			// seventh rung.
			streak = 0
			attempts = 0
			backoff = reconnectMinBackoff
			awaitingOutcome = false
			lastSilenceAttempt = 0
			pendingRebuild = true
			lastAttempt = time.Time{}
		}

		if !lastAttempt.IsZero() && time.Since(lastAttempt) < backoff {
			continue
		}

		// About to act on the tunnel, which is where the uplink check belongs
		// for the first time in an outage: recovery means re-resolving names
		// and rewriting peer configuration, and on a machine with no network
		// both are pointless while the DNS lookups that precede them can each
		// block for several seconds. The probe itself costs one TCP handshake,
		// so it is repeated on every attempt rather than cached: the machine
		// losing its network in the middle of an outage is exactly the event
		// that has to be noticed early.
		if rw.luid != 0 {
			verdict := network()
			if verdict.Up {
				rw.upstream = verdict.Source
			} else {
				// The verdict is acted on immediately. Waiting for a second
				// round used to be the guard against a single flaky probe, but
				// that guard now lives inside the verdict: several independent
				// signals, combined so that one of them working keeps the
				// watchdog healing. Waiting on top of that only delays the one
				// thing that helps while offline, which is standing still.
				underlayDownSince = time.Now()
				if !silenceUntil.IsZero() {
					// A quiet window cannot expire state on a path that is
					// not there, and leaving the peers stripped while
					// offline would make the rebuild wait for a window that
					// has nothing left to achieve. The rebuild that follows
					// the network coming back re-adds the peers anyway.
					silenceUntil = time.Time{}
					journalf("Auto-reconnect: dropping the silence window because the network is gone; the rebuild after it returns re-adds the peers")
				}
				pendingRebuild = true
				journalf("Auto-reconnect: the machine has no working network (%s), so the tunnel is left alone until it comes back", verdict.Detail())
				postWebhook(rw.config, "NETWORK DOWN", fmt.Sprintf("%s\nMode: %s\nFail Count: %d\nAction: holding the tunnel until the network returns; no recovery attempts while offline", verdict.Detail(), verdict.Mode, streak))
				journalEvent("NETWORK-DOWN", "mode", verdict.Mode, "verdict", verdict.Detail())
				streak = 0
				attempts = 0
				backoff = reconnectMinBackoff
				awaitingOutcome = false
				continue
			}
		}

		lastAttempt = time.Now()
		attempts++
		// The escalation the reference script uses, plus two rungs it cannot
		// pull from a shell script: a plain re-apply first, then tear the peer
		// down and build it again, then bind a new source port so the wedged
		// mapping on the path stops being matched at all, and finally go
		// completely quiet for longer than the path holds UDP state — the one
		// thing a reboot does that no recovery from inside a running service
		// could mimic until now.
		force := attempts > 1
		rotatePort := attempts > reconnectPortRotateAfter

		// The full rung: the network came back, so re-assert everything the
		// outage could have taken away. The peer-level ladder below assumes the
		// interface is intact — that its addresses, routes and DNS survived —
		// which is precisely what a long outage tends to break: Windows can
		// drop the address configuration of an adapter whose network went away,
		// take the adapter down, and leave the routing table to be rebuilt
		// around it. Rewriting peer configuration in that state succeeds and
		// changes nothing, which is how a tunnel stays down while the log says
		// the endpoint was re-applied successfully.
		if pendingRebuild {
			pendingRebuild = false
			force, rotatePort = true, true
			report := "the interface configuration was re-asserted"
			if rw.reassert != nil {
				if err := rw.reassert(); err != nil {
					report = "re-asserting the interface configuration failed: " + err.Error()
					journalf("Auto-reconnect: %s", report)
				} else {
					journalf("Auto-reconnect: addresses, routes, DNS and the adapter state were re-applied")
				}
			}
			ok, recoverReport := rw.recover(states, force, rotatePort, false)
			if ok {
				journalf("Auto-reconnect: tunnel rebuilt after the network returned, waiting for a handshake")
				journalEvent("REBUILD", "interface", report, "peers", recoverReport)
				awaitingOutcome = true
				postWebhook(rw.config, "RECOVERY ATTEMPTED", fmt.Sprintf("%s\n%s\nRebuilt the peer on a fresh source port after the network returned\nFail Count: %d\nDuration: %s", report, recoverReport, streak, sinceDown()))
				streak = 0
				continue
			}
			backoff *= 2
			if backoff > reconnectMaxBackoff {
				backoff = reconnectMaxBackoff
			}
			journalf("Auto-reconnect: rebuilding the tunnel after the network returned failed, next attempt in %v: %s", backoff, recoverReport)
			postWebhook(rw.config, "FAILED", fmt.Sprintf("%s\n%s\nNext attempt in: %v\nDuration: %s", report, recoverReport, backoff, sinceDown()))
			continue
		}

		// Enough rotations have failed that the path is wedged beyond a single
		// dead tuple. Strip the peers, let the path forget everything, and
		// rebuild on the next attempt after the window.
		if silenceUntil.IsZero() && silenceDue(attempts, lastSilenceAttempt) {
			// The attempt budget is spent whether or not the strip lands: if
			// the driver refuses the zero-peer write, retrying it on every
			// attempt would turn the escalation into a strip loop instead of
			// the ordinary attempt that follows.
			lastSilenceAttempt = attempts
			okStrip, stripReport := rw.recover(states, false, false, true)
			if okStrip {
				silenceUntil = time.Now().Add(reconnectSilenceWindow)
				journalf("Auto-reconnect: %d consecutive attempts with rotated ports did not help; going quiet for %v so the path's UDP state expires, then rebuilding", attempts-1, reconnectSilenceWindow)
				journalEvent("SILENCE", "after", fmt.Sprintf("%d attempts", attempts-1), "window", reconnectSilenceWindow.String())
				resyncSystemClock()
				// Report the streak before clearing it. During the window the
				// health checks keep failing (there is no peer to pass traffic
				// through), which is expected and harmless: nothing is sent.
				// No awaitingOutcome here, on purpose: that flag means "the
				// last write did not help, grow the patience", but during the
				// window no write is looking for an outcome — the only thing
				// being waited out is the window itself, and doubling the
				// backoff on every check inside it would just hand the rebuild
				// a maxed-out backoff it did nothing to earn. The rebuild the
				// window ends with sets the flag itself.
				postWebhook(rw.config, "RECOVERY ATTEMPTED", fmt.Sprintf("%s\nGoing quiet for %v to expire the path's UDP state\nFail Count: %d\nDuration: %s", stripReport, reconnectSilenceWindow, streak, sinceDown()))
				streak = 0
				continue
			}
			// Stripping the peers failed, which is itself diagnostic: fall
			// through to an ordinary attempt and try the quiet window again
			// after another full round of rotations.
			journalf("Auto-reconnect: unable to strip the peers for the silence window, continuing with ordinary attempts: %s", stripReport)
		}

		ok, report := rw.recover(states, force, rotatePort, false)
		if ok {
			if rotatePort {
				journalf("Auto-reconnect: endpoint re-applied on a new source port, waiting for a handshake")
			} else if force {
				journalf("Auto-reconnect: endpoint re-applied and the peer rebuilt from scratch, waiting for a handshake")
			} else {
				journalf("Auto-reconnect: endpoint re-applied, waiting for a handshake")
			}
			journalEvent("ATTEMPT", "n", strconv.Itoa(attempts), "force", strconv.FormatBool(force), "rotate_port", strconv.FormatBool(rotatePort), "result", report)
			// Report the streak before clearing it, and leave the backoff alone
			// until the next check says whether this attempt worked. streak
			// restarts so the new session gets a full threshold of checks to
			// complete its handshake in.
			awaitingOutcome = true
			postWebhook(rw.config, "RECOVERY ATTEMPTED", fmt.Sprintf("%s\nFail Count: %d\nDuration: %s", report, streak, sinceDown()))
			streak = 0
			continue
		}
		// The lookup or the write itself failed. That is known now rather than at
		// the next check, so back off immediately.
		awaitingOutcome = false
		backoff *= 2
		if backoff > reconnectMaxBackoff {
			backoff = reconnectMaxBackoff
		}
		journalf("Auto-reconnect: recovery failed, next attempt in %v: %s", backoff, report)
		journalEvent("ATTEMPT-FAILED", "n", strconv.Itoa(attempts), "next_in", backoff.String(), "detail", report)
		postWebhook(rw.config, "FAILED", fmt.Sprintf("Detail: %s\nFail Count: %d\nNext attempt in: %v\nDuration: %s", report, streak, backoff, sinceDown()))
	}
}

// inspect answers whether the tunnel is still doing its job. It returns the
// driver state alongside the verdict so that a recovery can reuse it instead of
// reading the driver twice.
func (rw *reconnectWatcher) inspect() ([]reconnectPeerState, bool, string) {
	states, err := readReconnectPeerStates(rw.adapter)
	if err != nil {
		return nil, false, fmt.Sprintf("cannot read the driver configuration: %v", err)
	}
	probe := rw.probeTarget
	// With a probe, the question is asked of the network once per check, not
	// once per peer: the probe target is a fixed endpoint, so N monitored
	// peers would otherwise mean N probes and N times the timeout spent
	// re-measuring the same thing. The verdict the probe produces is the same
	// for every peer; the peers only differ in how their handshake state
	// explains a failure.
	probeResult := reconnect.Result{}
	if probe != "" {
		probeResult = reconnect.Probe(rw.method, probe, rw.timeout)
	}
	monitored := 0
	for i := range rw.config.Peers {
		peer := &rw.config.Peers[i]
		host, ok := rw.hosts[peer.PublicKey]
		if !ok || len(host) == 0 {
			continue
		}
		monitored++
		var state *reconnectPeerState
		for j := range states {
			if states[j].publicKey == peer.PublicKey {
				state = &states[j]
				break
			}
		}
		if state == nil {
			continue
		}

		if probe != "" {
			if !probeResult.Healthy() {
				// A fresh handshake changes the meaning of the failure: the
				// tunnel itself is up, so endpoint surgery on our side has
				// nothing to fix. Name that in the detail so the log and the
				// webhook point at the probe target or the far end instead of
				// inviting another round of endpoint recovery.
				if state.hasHandshake() && time.Since(state.lastHandshake) < reconnect.HandshakeThreshold(state.persistentKeepalive) {
					return states, false, fmt.Sprintf("probe %s failed: %v (the handshake with %s is fresh, so the tunnel itself is up and the failure is beyond it)", probe, probeResult.Err, host)
				}
				return states, false, fmt.Sprintf("probe %s failed: %v", probe, probeResult.Err)
			}
			continue
		}

		if state.persistentKeepalive == 0 {
			if !rw.warnedNoKeepalive {
				rw.warnedNoKeepalive = true
				journalf("Auto-reconnect: cannot judge %s by handshake age because PersistentKeepalive is not set on the peer; set PersistentKeepalive, or set ReconnectProbe, to make the watchdog effective", host)
			}
			continue
		}
		// Not rw.threshold: this one is how stale a handshake may get, which is
		// a different question from how many failed probes are tolerated.
		ageLimit := reconnect.HandshakeThreshold(state.persistentKeepalive)
		if !state.hasHandshake() {
			return states, false, fmt.Sprintf("no handshake with %s has ever completed", host)
		}
		if age := time.Since(state.lastHandshake); age > ageLimit {
			return states, false, fmt.Sprintf("no handshake with %s for %v (threshold %v)", host, age.Round(time.Second), ageLimit)
		}
	}
	if monitored == 0 {
		return states, true, ""
	}
	return states, true, ""
}

func (s *reconnectPeerState) hasHandshake() bool {
	return !s.lastHandshake.IsZero()
}

// recover re-resolves every watched endpoint and pushes the result back into the
// driver. It reports whether the new configuration could be applied at all, not
// whether the tunnel came back: that is decided by the next health check.
//
// With force set, the peers are rebuilt from scratch rather than updated in
// place. That is the equivalent of the force branch in the reference script,
// which deletes the peer and sets it up again, and it throws away the session
// and its handshake state along the way.
//
// With rotatePort set, the listen port is rebound to a fresh random value in
// the same call. Everything else about the configuration stays put, so from
// the driver's point of view this is just another configuration write; from
// the path's point of view it is a different five-tuple, which is the only
// thing that helps when a middlebox holds a dead mapping for the old one.
// The rotation applies to the runtime configuration only: the stored
// configuration keeps its original port, so a manual deactivate/activate or a
// reboot puts it back.
//
// With strip set, the peers are removed and nothing is re-added: the driver
// stops sending on the UDP socket entirely, so every stateful device on the
// path can finally age out whatever it holds for the old tuple. The caller
// waits reconnectSilenceWindow before calling again, and the next ordinary
// call rebuilds the peers. Endpoint resolution is skipped on this rung —
// there is nothing to send the answer to — so the report is short by design.
// The stored configuration is never touched by any of these rungs.
func (rw *reconnectWatcher) recover(states []reconnectPeerState, force, rotatePort, strip bool) (bool, string) {
	var report strings.Builder
	if strip {
		configMutationLock.Lock()
		// REPLACE_PEERS with a zero peer count is "remove everything, add
		// nothing": the buffer still carries the peer blobs ToDriverConfiguration
		// wrote, but the driver reads exactly PeerCount of them, which is none.
		interfaze, size := rw.config.ToDriverConfiguration()
		interfaze.Flags |= driver.InterfaceReplacePeers
		interfaze.PeerCount = 0
		err := rw.adapter.SetConfiguration(interfaze, size)
		configMutationLock.Unlock()
		if err != nil {
			return false, "unable to remove the peers for the silence window: " + err.Error()
		}
		journalf("Auto-reconnect: peers removed, the UDP socket goes quiet so the path's state can expire")
		return true, "peers removed so every stateful device on the path ages out its UDP state"
	}
	resolved := make(map[conf.Key]string, len(rw.hosts))
	for i := range rw.config.Peers {
		peer := &rw.config.Peers[i]
		host, ok := rw.hosts[peer.PublicKey]
		if !ok || len(host) == 0 {
			continue
		}
		var current string
		for j := range states {
			if states[j].publicKey == peer.PublicKey && states[j].hasEndpoint {
				current = states[j].endpointHost
			}
		}
		address, method, err := resolveEndpointHost(host, current, rw.upstream)
		if err != nil {
			if report.Len() > 0 {
				report.WriteByte('\n')
			}
			fmt.Fprintf(&report, "%s: %v", host, err)
			journalf("Auto-reconnect: every resolution method failed for %s: %v", host, err)
			continue
		}
		resolved[peer.PublicKey] = address
		if report.Len() > 0 {
			report.WriteByte('\n')
		}
		if address == current {
			fmt.Fprintf(&report, "%s: still %s (via %s), re-applying to force a new handshake", host, address, method)
			journalf("Auto-reconnect: %s still resolves to %s (via %s), re-applying the endpoint to force a new handshake", host, address, method)
		} else {
			fmt.Fprintf(&report, "%s: %s -> %s (via %s)", host, describeEndpoint(current), address, method)
			journalf("Auto-reconnect: %s moved from %s to %s (via %s), re-applying the endpoint", host, describeEndpoint(current), address, method)
		}
	}
	if len(resolved) == 0 {
		if report.Len() == 0 {
			report.WriteString("nothing to re-resolve")
		}
		return false, report.String()
	}
	if force {
		report.WriteString("\nrebuilt the peer from scratch instead of updating it in place")
		journalf("Auto-reconnect: rebuilding the peer from scratch")
	}
	var newPort uint16
	if rotatePort {
		port, err := randomListenPort(rw.config.Interface.ListenPort)
		if err != nil {
			report.WriteString("\nlisten port rotation skipped: " + err.Error())
			journalf("Auto-reconnect: unable to pick a new listen port: %v", err)
		} else {
			newPort = port
			fmt.Fprintf(&report, "\nlisten port rotated from %d to %d to escape a stale mapping on the path", rw.config.Interface.ListenPort, port)
			journalf("Auto-reconnect: rotating the listen port from %d to %d, the path holds a dead mapping for the old one", rw.config.Interface.ListenPort, port)
		}
	}

	configMutationLock.Lock()
	for i := range rw.config.Peers {
		if address, ok := resolved[rw.config.Peers[i].PublicKey]; ok {
			rw.config.Peers[i].Endpoint.Host = address
		}
	}
	if newPort != 0 {
		rw.config.Interface.ListenPort = newPort
	}
	interfaze, size := rw.config.ToDriverConfiguration()
	if force {
		// WIREGUARD_INTERFACE_REPLACE_PEERS means "remove all peers before
		// adding new ones". Asking for that in the same call that carries the
		// new configuration means the peer and its session are built again
		// without ever leaving the interface without a peer, which is what a
		// separate remove-then-add pair would do.
		interfaze.Flags |= driver.InterfaceReplacePeers
	}
	err := rw.adapter.SetConfiguration(interfaze, size)
	configMutationLock.Unlock()
	if err != nil {
		return false, fmt.Sprintf("%s\nUnable to apply the new configuration: %v", report.String(), err)
	}
	return true, report.String()
}

func describeEndpoint(host string) string {
	if len(host) == 0 {
		return "(unset)"
	}
	return host
}

// resolveEndpointHost resolves host through the system resolver and then through
// three independent resolvers, mirroring the fallback chain the reference
// script uses.
//
// The chain is DNS-free from the second rung on, and that is not a detail: on a
// full-tunnel client the machine's DNS configuration points into the tunnel
// whenever the session is down, so the system resolver is broken at exactly the
// moment it is needed. Falling back to a resolver that is addressed by name —
// DoH at https://dns.alidns.com, or ip-api.com — inherits the same broken
// lookup and deadlocks: names cannot be resolved because the tunnel is down,
// and the tunnel cannot be brought back because the name cannot be resolved.
// A short outage hides the deadlock because the resolver cache still has an
// answer; a long one is where it bites. So the rungs that matter address their
// resolver by literal IP, and bind the socket to the uplink's own address so
// the query cannot be routed back into the dead tunnel by its default route.
//
// current is the address the tunnel is already using, and it is known to be
// broken: the watchdog only gets this far after the tunnel stopped passing
// traffic. That changes what counts as an answer. The usual reason a dynamic
// address looks stale is that some resolver still holds the old answer in its
// cache, and a cached answer is not an error, it is a successful lookup that
// returns an outdated value. So stopping at the first resolver that succeeds
// would stop at precisely the cache that needs to be bypassed, which is the
// opposite of what the fallbacks are for. Every resolver is asked instead, an
// address other than current is preferred, and because the resolvers keep
// independent caches, whichever expires first is the one that finds the new
// address.
func resolveEndpointHost(host, current string, source net.IP) (address string, method string, err error) {
	if err := conf.FlushResolverCache(); err != nil {
		journalf("Auto-reconnect: unable to flush the DNS resolver cache: %v", err)
	}

	resolvers := []struct {
		name   string
		lookup func(string) ([]string, error)
	}{
		{"system resolver", conf.ResolveHostnameCandidates},
		{"public DNS over UDP", func(host string) ([]string, error) {
			// A UDP round trip, not an HTTP request: three seconds per server
			// bounds this rung at twelve seconds worst case, and the run only
			// gets that far when the machine's own resolver is broken.
			return reconnect.ResolveOverPlainDNS(host, source, reconnectUnderlayTimeout)
		}},
		{"DNS over HTTPS", func(host string) ([]string, error) {
			return resolveViaDoH(host, source)
		}},
		{"ip-api.com over plain HTTP", func(host string) ([]string, error) {
			return resolveViaIPAPI(host, source)
		}},
	}

	var staleAddress, staleMethod string
	for _, resolver := range resolvers {
		candidates, lookupErr := resolver.lookup(host)
		if lookupErr != nil {
			journalf("Auto-reconnect: the %s lookup failed for %s: %v", resolver.name, host, lookupErr)
			continue
		}
		found := ""
		for _, candidate := range candidates {
			if candidate != current {
				found = candidate
				break
			}
		}
		if found != "" {
			return found, resolver.name, nil
		}
		if len(candidates) > 0 && staleAddress == "" {
			staleAddress, staleMethod = candidates[0], resolver.name
		}
		journalf("Auto-reconnect: the %s still returns the address the tunnel is already using, so asking the next resolver", resolver.name)
	}

	if staleAddress != "" {
		// Every resolver agrees on the address that is already in use, so the
		// DNS record has most likely not been updated yet. Hand that address
		// back anyway: re-applying it forces a fresh handshake, which repairs
		// the case where the session and not the address was the problem.
		journalf("Auto-reconnect: no resolver has a different address for %s, so the DNS record has probably not been updated yet", host)
		return staleAddress, staleMethod, nil
	}
	return "", "", errors.New("the system resolver, public DNS over UDP, DNS over HTTPS and ip-api.com all failed")
}

// resolveViaDoH asks AliDNS over HTTPS at a literal address. The request goes
// to a fixed public resolver rather than to whatever the machine has
// configured, which is the point: it is an independent cache, and addressing it
// by IP keeps the request from depending on the system resolver that a dead
// full-tunnel session has taken down with it.
//
// If the literal address is unreachable — a network that only allows its own
// resolver, an IPv6-only path — the same query is retried against the name, and
// that attempt only works when the machine's own resolution does.
func resolveViaDoH(host string, source net.IP) ([]string, error) {
	addresses, pinnedErr := doHLookup(host, source, "223.5.5.5:443")
	if pinnedErr == nil {
		return addresses, nil
	}
	addresses, err := doHLookup(host, source, "")
	if err == nil {
		return addresses, nil
	}
	return nil, fmt.Errorf("%v; addressing it by name instead failed too: %v", pinnedErr, err)
}

// doHLookup performs the query, pinning the connection to pinned when it is not
// empty. Pinning is done in DialContext rather than in the URL so that the
// certificate and the Host header still name dns.alidns.com, which is what the
// server presents.
func doHLookup(host string, source net.IP, pinned string) ([]string, error) {
	dialer := &net.Dialer{Timeout: reconnectHTTPTimeout}
	if source != nil {
		dialer.LocalAddr = &net.TCPAddr{IP: source}
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if pinned != "" {
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, pinned)
		}
		transport.TLSClientConfig.ServerName = "dns.alidns.com"
	} else {
		transport.DialContext = dialer.DialContext
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: reconnectHTTPTimeout, Transport: transport}
	request, err := http.NewRequest(http.MethodGet, "https://dns.alidns.com/resolve?name="+url.QueryEscape(host)+"&type=A", nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/dns-json")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %s", response.Status)
	}
	var parsed struct {
		Status int `json:"Status"`
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	if parsed.Status != 0 {
		return nil, fmt.Errorf("resolver returned status %d", parsed.Status)
	}
	var addresses []string
	for _, answer := range parsed.Answer {
		if answer.Type != 1 {
			continue
		}
		if address, err := netip.ParseAddr(answer.Data); err == nil && address.Is4() {
			addresses = append(addresses, address.String())
		}
	}
	if len(addresses) == 0 {
		return nil, errors.New("no A record in the response")
	}
	return addresses, nil
}

// resolveViaIPAPI asks ip-api.com, which resolves the name with its own
// resolver and answers with the address rather than with the name. It is the
// last resort: plain HTTP, and a fourth cache that is independent of the
// machine's resolver and of AliDNS. It is the only rung that still needs the
// system resolver to reach it, which is why it sits at the end of the chain;
// the socket is bound to the uplink's address so that at least the route
// cannot send it into the dead tunnel.
func resolveViaIPAPI(host string, source net.IP) ([]string, error) {
	dialer := &net.Dialer{Timeout: reconnectHTTPTimeout}
	if source != nil {
		dialer.LocalAddr = &net.TCPAddr{IP: source}
	}
	client := &http.Client{Timeout: reconnectHTTPTimeout, Transport: &http.Transport{DialContext: dialer.DialContext}}
	defer client.CloseIdleConnections()
	response, err := client.Get("http://ip-api.com/line/" + url.PathEscape(host) + "?fields=query")
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<12))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %s", response.Status)
	}
	text := strings.TrimSpace(string(body))
	if address, err := netip.ParseAddr(text); err == nil && address.Is4() {
		return []string{address.String()}, nil
	}
	return nil, fmt.Errorf("unexpected response %q", text)
}

// randomListenPort draws a port for the listen-port rotation. Ports below
// 10240 stay out of the way of well-known services, and the port currently
// bound is excluded because reusing it would re-match the very mapping the
// rotation is trying to escape. The draw is retried rather than remapped so
// that the values stay uniformly distributed over the whole usable range.
func randomListenPort(current uint16) (uint16, error) {
	for i := 0; i < 32; i++ {
		var b [2]byte
		if _, err := crand.Read(b[:]); err != nil {
			return 0, err
		}
		port := uint16(b[0])<<8 | uint16(b[1])
		if port < 10240 || port == current {
			continue
		}
		return port, nil
	}
	return 0, errors.New("no usable port drawn after 32 tries")
}

// silenceDue reports whether attempt number attempts should open the quiet
// window. It fires once reconnectSilenceAfter attempts have passed since the
// last window was attempted — opened or refused, both spend the round — so
// that a driver refusing the zero-peer write is retried after another full
// round of rotations rather than on every attempt.
func silenceDue(attempts, lastSilenceAttempt int) bool {
	return attempts > reconnectSilenceAfter && attempts-lastSilenceAttempt >= reconnectSilenceAfter
}

// resyncSystemClock asks the Windows time service to step the clock. It is
// called when the watchdog reaches the silence rung, because one of the ways
// handshakes can fail silently is a clock that stepped backwards: the peer
// replay window rejects any timestamp older than the greatest one it has seen,
// and no amount of rebuilding on our side helps while the clock is still
// wrong. Removing and re-adding the peer in the force rung clears the stored
// greatest-timestamp, so the pairing of the two rungs covers the backward
// step: resync corrects the clock, the rebuild clears the window. Failure is
// logged and never affects the recovery path — the Windows time service may
// not be running, and the rung is a best effort on a side hypothesis.
func resyncSystemClock() {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	// The absolute path is deliberate: this runs as LocalSystem and should
	// not depend on what the service's PATH happens to contain.
	cmd := exec.CommandContext(ctx, `C:\Windows\System32\w32tm.exe`, "/resync")
	output, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(output))
	if err != nil {
		journalf("Auto-reconnect: the best-effort time resync failed: %v (%s)", err, text)
		return
	}
	journalf("Auto-reconnect: best-effort time resync: %s", text)
}

// postWebhook reports a state change to ReconnectWebhook when one is
// configured. Failures are logged and never affect the tunnel.
func postWebhook(config *conf.Config, status, detail string) {
	endpoint := strings.TrimSpace(config.Interface.ReconnectWebhook)
	if endpoint == "" {
		return
	}
	content := fmt.Sprintf("[WG-WIN] STATUS: %s\nTunnel: %s\nTime: %s\n%s",
		status, config.Name, time.Now().Format("2006-01-02 15:04:05"), detail)
	payload, err := json.Marshal(map[string]any{
		"msgtype": "text",
		"text":    map[string]string{"content": content},
	})
	if err != nil {
		journalf("Auto-reconnect: unable to encode the webhook payload: %v", err)
		return
	}
	client := &http.Client{Timeout: reconnectHTTPTimeout}
	response, err := client.Post(endpoint, "application/json", bytes.NewReader(payload))
	if err != nil {
		journalf("Auto-reconnect: unable to post to the webhook: %v", err)
		return
	}
	io.Copy(io.Discard, io.LimitReader(response.Body, 1<<12))
	response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		journalf("Auto-reconnect: the webhook answered %s", response.Status)
	}
}
