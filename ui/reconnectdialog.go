/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package ui

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lxn/walk"

	"golang.zx2c4.com/wireguard/windows/conf"
	"golang.zx2c4.com/wireguard/windows/l18n"
	"golang.zx2c4.com/wireguard/windows/manager"
	"golang.zx2c4.com/wireguard/windows/reconnect"
)

// reconnectSettings is the part of a tunnel's configuration that the watchdog
// runs on, pulled out of conf.Config so that both dialogs below can talk about
// it without repeating the "zero means default" rules.
type reconnectSettings struct {
	enabled   bool
	method    reconnect.Method
	target    string
	interval  time.Duration
	timeout   time.Duration
	threshold int
	// netMode is all, any or off; netEnabled is the same thing as a boolean so
	// that the wording below does not have to compare strings.
	netMode    string
	netEnabled bool
	netTargets string
	netSignals string
}

func settingsFromConfig(c *conf.Config) reconnectSettings {
	return reconnectSettings{
		enabled:    !c.Interface.AutoReconnectOff,
		method:     reconnect.ParseMethod(c.Interface.ReconnectMethod),
		target:     strings.TrimSpace(c.Interface.ReconnectProbe),
		interval:   reconnect.Interval(c.Interface.ReconnectInterval),
		timeout:    reconnect.Timeout(c.Interface.ReconnectTimeout),
		threshold:  reconnect.Threshold(c.Interface.ReconnectThreshold),
		netMode:    reconnect.ParseNetCheckMode(c.Interface.ReconnectNetCheck),
		netEnabled: reconnect.NetCheckEnabled(c.Interface.ReconnectNetCheck),
		netTargets: c.Interface.ReconnectNetCheckTargets,
		netSignals: c.Interface.ReconnectNetCheckSignals,
	}
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

// reconnectStatusDialog shows what the watchdog would be looking at right now.
// The probe runs here, in the user interface process, rather than being read out
// of the tunnel service, because the two do not talk to each other; the point
// is that both use the very same reconnect package, so the numbers agree.
type reconnectStatusDialog struct {
	*walk.Dialog

	tunnel  *manager.Tunnel
	setting reconnectSettings

	tunnelName *walk.LineEdit
	enabled    *walk.LineEdit
	method     *walk.LineEdit
	target     *walk.LineEdit
	interval   *walk.LineEdit
	timeout    *walk.LineEdit
	threshold  *walk.LineEdit

	endpoint   *walk.LineEdit
	handshake  *walk.LineEdit
	traffic    *walk.LineEdit
	verdict    *walk.LineEdit
	result     *walk.LineEdit
	latency    *walk.LineEdit
	failures   *walk.LineEdit
	netCheck   *walk.LineEdit
	checksUsed *walk.LineEdit
	network    *walk.LineEdit
	netDetail  *walk.LineEdit

	footer *walk.TextLabel

	stopOnce sync.Once
	stop     chan struct{}

	streak int
}

func runReconnectStatusDialog(owner walk.Form, tunnel *manager.Tunnel) {
	if tunnel == nil {
		return
	}
	dlg, err := newReconnectStatusDialog(owner, tunnel)
	if showError(err, owner) {
		return
	}
	dlg.Run()
}

func (dlg *reconnectStatusDialog) addRow(layout *walk.GridLayout, row int, caption string) (*walk.LineEdit, error) {
	label, err := walk.NewTextLabel(dlg)
	if err != nil {
		return nil, err
	}
	label.SetTextAlignment(walk.AlignHNearVCenter)
	label.SetText(caption)
	layout.SetRange(label, walk.Rectangle{0, row, 1, 1})

	value, err := walk.NewLineEdit(dlg)
	if err != nil {
		return nil, err
	}
	value.SetReadOnly(true)
	value.SetText(l18n.Sprintf("(unknown)"))
	layout.SetRange(value, walk.Rectangle{1, row, 1, 1})
	return value, nil
}

func newReconnectStatusDialog(owner walk.Form, tunnel *manager.Tunnel) (*reconnectStatusDialog, error) {
	var err error
	var disposables walk.Disposables
	defer disposables.Treat()

	dlg := &reconnectStatusDialog{
		tunnel: tunnel,
		stop:   make(chan struct{}),
	}

	// The stored configuration says what the watchdog is set up to do.
	stored, err := tunnel.StoredConfig()
	if err != nil {
		return nil, err
	}
	dlg.setting = settingsFromConfig(&stored)

	if dlg.Dialog, err = walk.NewDialog(owner); err != nil {
		return nil, err
	}
	disposables.Add(dlg)
	dlg.SetTitle(l18n.Sprintf("Reconnect status – %s", tunnel.Name))
	dlg.SetIcon(owner.Icon())
	if icon, err := loadSystemIcon("imageres", -114, 32); err == nil {
		dlg.SetIcon(icon)
	}
	layout := walk.NewGridLayout()
	layout.SetSpacing(6)
	layout.SetMargins(walk.Margins{10, 10, 10, 10})
	layout.SetColumnStretchFactor(1, 3)
	dlg.SetLayout(layout)
	dlg.SetMinMaxSize(walk.Size{560, 380}, walk.Size{0, 0})

	row := 0
	for _, item := range []struct {
		caption string
		target  **walk.LineEdit
	}{
		{l18n.Sprintf("Tunnel:"), &dlg.tunnelName},
		{l18n.Sprintf("Automatic reconnect:"), &dlg.enabled},
		{l18n.Sprintf("Probe method:"), &dlg.method},
		{l18n.Sprintf("Probe target:"), &dlg.target},
		{l18n.Sprintf("Probe interval:"), &dlg.interval},
		{l18n.Sprintf("Probe timeout:"), &dlg.timeout},
		{l18n.Sprintf("Failures tolerated:"), &dlg.threshold},
		{l18n.Sprintf("Current endpoint:"), &dlg.endpoint},
		{l18n.Sprintf("Last handshake:"), &dlg.handshake},
		{l18n.Sprintf("Traffic:"), &dlg.traffic},
		{l18n.Sprintf("Probe result:"), &dlg.result},
		{l18n.Sprintf("Latency:"), &dlg.latency},
		{l18n.Sprintf("Failures in a row:"), &dlg.failures},
		{l18n.Sprintf("Network check:"), &dlg.netCheck},
		{l18n.Sprintf("Checks used:"), &dlg.checksUsed},
		{l18n.Sprintf("Network:"), &dlg.network},
		{l18n.Sprintf("Network detail:"), &dlg.netDetail},
		{l18n.Sprintf("Assessment:"), &dlg.verdict},
	} {
		value, err := dlg.addRow(layout, row, item.caption)
		if err != nil {
			return nil, err
		}
		*item.target = value
		row++
	}

	footer, err := walk.NewTextLabel(dlg)
	if err != nil {
		return nil, err
	}
	layout.SetRange(footer, walk.Rectangle{0, row, 2, 1})
	footer.SetText(l18n.Sprintf("Shows what the tunnel check is seeing. The actual checking and reconnecting is done by the tunnel service."))
	dlg.footer = footer
	row++

	buttons, err := walk.NewComposite(dlg)
	if err != nil {
		return nil, err
	}
	layout.SetRange(buttons, walk.Rectangle{0, row, 2, 1})
	buttons.SetLayout(walk.NewHBoxLayout())
	buttons.Layout().SetMargins(walk.Margins{})

	// Bottom left, before the probe button: this is the question people ask
	// right after looking at the numbers above it.
	diagnosticsButton, err := walk.NewPushButton(buttons)
	if err != nil {
		return nil, err
	}
	diagnosticsButton.SetText(l18n.Sprintf("&View log"))
	diagnosticsButton.SetToolTipText(l18n.Sprintf("Shows this feature's own log for this tunnel: what the watchdog decided and why, with the state of the machine's network at each decision. It is written beside the shared log but kept separate from it, so a long outage can still be explained afterwards."))
	diagnosticsButton.Clicked().Attach(dlg.viewLog)

	refreshButton, err := walk.NewPushButton(buttons)
	if err != nil {
		return nil, err
	}
	refreshButton.SetText(l18n.Sprintf("&Probe now"))
	refreshButton.Clicked().Attach(dlg.refreshNow)

	walk.NewHSpacer(buttons)
	closeButton, err := walk.NewPushButton(buttons)
	if err != nil {
		return nil, err
	}
	closeButton.SetText(l18n.Sprintf("Close"))
	closeButton.Clicked().Attach(dlg.Cancel)
	dlg.SetCancelButton(closeButton)
	dlg.SetDefaultButton(refreshButton)

	dlg.fillSettings()
	dlg.Starting().Attach(dlg.start)
	dlg.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		dlg.stopOnce.Do(func() { close(dlg.stop) })
	})

	disposables.Spare()
	return dlg, nil
}

func (dlg *reconnectStatusDialog) fillSettings() {
	dlg.tunnelName.SetText(dlg.tunnel.Name)
	if dlg.setting.enabled {
		dlg.enabled.SetText(l18n.Sprintf("enabled"))
	} else {
		dlg.enabled.SetText(l18n.Sprintf("disabled"))
	}
	if dlg.setting.target == "" {
		dlg.method.SetText(l18n.Sprintf("not used, judging by handshake age"))
		dlg.target.SetText(l18n.Sprintf("not configured"))
	} else {
		dlg.method.SetText(dlg.setting.method.String())
		dlg.target.SetText(dlg.setting.target)
	}
	dlg.interval.SetText(fmt.Sprintf("%v", dlg.setting.interval))
	dlg.timeout.SetText(fmt.Sprintf("%v", dlg.setting.timeout))
	dlg.threshold.SetText(strconv.Itoa(dlg.setting.threshold))
	switch dlg.setting.netMode {
	case reconnect.NetCheckOff:
		dlg.netCheck.SetText(l18n.Sprintf("off, every attempt is made"))
	case reconnect.NetCheckAny:
		dlg.netCheck.SetText(l18n.Sprintf("on, any failing check means the network is down"))
	default:
		dlg.netCheck.SetText(l18n.Sprintf("on, all checks have to fail"))
	}
	if dlg.setting.netEnabled {
		dlg.checksUsed.SetText(reconnect.DescribeSignalSet(dlg.setting.netSignals))
	} else {
		dlg.checksUsed.SetText("-")
	}
}

func (dlg *reconnectStatusDialog) stopped() bool {
	select {
	case <-dlg.stop:
		return true
	default:
		return false
	}
}

func (dlg *reconnectStatusDialog) start() {
	go func() {
		ticker := time.NewTicker(dlg.setting.interval)
		defer ticker.Stop()
		dlg.refreshOnce()
		for {
			select {
			case <-dlg.stop:
				return
			case <-ticker.C:
				dlg.refreshOnce()
			}
		}
	}()
}

func (dlg *reconnectStatusDialog) refreshNow() {
	go dlg.refreshOnce()
}

// viewLog opens the feature's log for this tunnel.
func (dlg *reconnectStatusDialog) viewLog() {
	runDiagnosticsDialog(dlg, dlg.tunnel.Name)
}

func (dlg *reconnectStatusDialog) refreshOnce() {
	var result reconnect.Result
	if dlg.setting.target != "" {
		result = reconnect.Probe(dlg.setting.method, dlg.setting.target, dlg.setting.timeout)
	} else {
		result = reconnect.Result{Err: errors.New(l18n.Sprintf("no probe target is configured"))}
	}
	// The network check runs here rather than being read out of the service,
	// for the same reason the probe does: both sides call into the same
	// package, so the sentence on screen describes the same thing the service
	// is acting on. A tunnel that is down while the machine has no network is
	// the case this exists to make visible — otherwise the honest reading of
	// "the service is re-resolving the endpoint" is a guess that looks like a
	// stall.
	var network reconnect.NetVerdict
	if dlg.setting.enabled && dlg.setting.netEnabled {
		// The probe timeout is the right budget for a single signal, but the
		// check has several; an operator who set the probe timeout to 30
		// seconds should not make this dialog take two minutes to refresh.
		netTimeout := dlg.setting.timeout
		if netTimeout > 3*time.Second {
			netTimeout = 3 * time.Second
		}
		network = reconnect.CheckNetwork(reconnect.NetCheckOptions{
			Mode:      dlg.setting.netMode,
			Targets:   splitTargets(dlg.setting.netTargets),
			Signals:   dlg.setting.netSignals,
			DNSName:   reconnect.DefaultNetCheckDNSName,
			Timeout:   netTimeout,
			Interrupt: dlg.stop,
		})
	}
	// Reading the live peer state goes through the manager service, which is
	// the only side allowed to open the driver.
	runtime, runtimeErr := dlg.tunnel.RuntimeConfig()
	var peer *conf.Peer
	if runtimeErr == nil && len(runtime.Peers) > 0 {
		peer = &runtime.Peers[0]
	}
	if dlg.stopped() {
		return
	}
	dlg.Synchronize(func() {
		if dlg.stopped() || !dlg.Visible() {
			return
		}
		dlg.apply(result, peer, runtimeErr, network)
	})
}

func (dlg *reconnectStatusDialog) apply(result reconnect.Result, peer *conf.Peer, runtimeErr error, network reconnect.NetVerdict) {
	if dlg.setting.target != "" && !result.Healthy() {
		dlg.streak++
	} else if dlg.setting.target != "" {
		dlg.streak = 0
	}

	if dlg.setting.target == "" {
		dlg.result.SetText(l18n.Sprintf("no probe configured"))
		dlg.latency.SetText("-")
	} else {
		dlg.result.SetText(result.String())
		if result.Healthy() {
			dlg.latency.SetText(fmt.Sprintf("%d ms", result.Latency.Milliseconds()))
		} else {
			dlg.latency.SetText("-")
		}
	}
	dlg.failures.SetText(strconv.Itoa(dlg.streak))

	switch {
	case !dlg.setting.netEnabled:
		dlg.network.SetText(l18n.Sprintf("not checked, disabled in the settings"))
		dlg.netDetail.SetText("-")
	case network.Mode == "":
		dlg.network.SetText(l18n.Sprintf("(not measured)"))
		dlg.netDetail.SetText("-")
	case network.Up:
		dlg.network.SetText(l18n.Sprintf("the machine has a working network"))
		dlg.netDetail.SetText(network.Detail())
	default:
		dlg.network.SetText(l18n.Sprintf("the machine has no usable network"))
		dlg.netDetail.SetText(network.Detail())
	}

	if runtimeErr != nil {
		dlg.endpoint.SetText(l18n.Sprintf("(unavailable: %v)", runtimeErr))
		dlg.handshake.SetText(l18n.Sprintf("(unavailable)"))
		dlg.traffic.SetText(l18n.Sprintf("(unavailable)"))
		dlg.verdict.SetText(l18n.Sprintf("the tunnel is not running"))
		return
	}
	if peer == nil {
		dlg.endpoint.SetText(l18n.Sprintf("(none)"))
		dlg.handshake.SetText(l18n.Sprintf("(none)"))
		dlg.traffic.SetText(l18n.Sprintf("(none)"))
		dlg.verdict.SetText(l18n.Sprintf("no peer in the running configuration"))
		return
	}
	dlg.endpoint.SetText(peer.Endpoint.String())
	if peer.LastHandshakeTime.IsEmpty() {
		dlg.handshake.SetText(l18n.Sprintf("never"))
	} else {
		dlg.handshake.SetText(peer.LastHandshakeTime.String())
	}
	dlg.traffic.SetText(l18n.Sprintf("received %s, sent %s", peer.RxBytes.String(), peer.TxBytes.String()))
	dlg.verdict.SetText(dlg.assess(result, peer, network))
	// Keeping the timestamp visible is what makes "it refreshes on its own"
	// something you can check rather than something you have to believe.
	dlg.footer.SetText(l18n.Sprintf("Shows what the tunnel check is seeing. The actual checking and reconnecting is done by the tunnel service. Last check: %s",
		time.Now().Format("15:04:05")))
}

// assess answers the same question the tunnel service asks itself, in the same
// order: probe first when one is configured, otherwise handshake age against
// the same threshold the watchdog uses. On top of that verdict it says what the
// service is doing about it, which is the part that used to be missing: a
// tunnel that is down is not a dead end, it is a tunnel the service is working
// on — unless the machine has no network, in which case the service is
// deliberately standing still and saying so is the difference between "stuck"
// and "waiting".
func (dlg *reconnectStatusDialog) assess(result reconnect.Result, peer *conf.Peer, network reconnect.NetVerdict) string {
	healthy, detail := dlg.judge(result, peer)
	if healthy {
		return l18n.Sprintf("the tunnel is carrying traffic")
	}
	if !dlg.setting.enabled {
		return l18n.Sprintf("the tunnel is down and automatic reconnect is switched off, so nothing will be done about it")
	}
	if dlg.streak < dlg.setting.threshold {
		return l18n.Sprintf("no answer yet (%d of %d failures): %s", dlg.streak, dlg.setting.threshold, detail)
	}
	if dlg.setting.netEnabled && network.Mode != "" && !network.Up {
		return l18n.Sprintf("the tunnel is down and the machine has no network: the service is holding off until the network returns, then it rebuilds the tunnel")
	}
	if !dlg.setting.netEnabled {
		return l18n.Sprintf("the tunnel is down: the service keeps retrying (re-resolve, rebuild the peer, rotate the port); the network check is off, so it cannot tell that the machine is offline")
	}
	return l18n.Sprintf("the tunnel is down while the machine has a network: the service is recovering it (re-resolve, rebuild the peer, rotate the port)")
}

// judge is the verdict itself, without the wording around it.
func (dlg *reconnectStatusDialog) judge(result reconnect.Result, peer *conf.Peer) (healthy bool, detail string) {
	if dlg.setting.target != "" {
		if result.Healthy() {
			return true, ""
		}
		return false, result.String()
	}
	if peer.PersistentKeepalive == 0 {
		return false, l18n.Sprintf("cannot be judged: no probe target and no PersistentKeepalive")
	}
	if peer.LastHandshakeTime.IsEmpty() {
		return false, l18n.Sprintf("no handshake has completed yet")
	}
	threshold := reconnect.HandshakeThreshold(peer.PersistentKeepalive)
	age := time.Duration(peer.LastHandshakeTime)
	if age > threshold {
		return false, l18n.Sprintf("no handshake for %v, past the %v threshold", age.Round(time.Second), threshold)
	}
	return true, ""
}

// joinTargets normalises the list the same way the configuration parser does,
// so that what the dialog stores and what a hand-edited file produces agree.
func joinTargets(text string) string {
	return strings.Join(splitTargets(text), ", ")
}

// splitTargets turns the stored comma-separated list back into the slice the
// check expects.
func splitTargets(list string) []string {
	var targets []string
	for _, target := range strings.Split(list, ",") {
		if target = strings.TrimSpace(target); target != "" {
			targets = append(targets, target)
		}
	}
	return targets
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

type reconnectSettingsDialog struct {
	*walk.Dialog

	enabled         *walk.CheckBox
	method          *walk.ComboBox
	target          *walk.LineEdit
	interval        *walk.LineEdit
	timeout         *walk.LineEdit
	threshold       *walk.LineEdit
	webhook         *walk.LineEdit
	netCheck        *walk.ComboBox
	netSignalsGroup *walk.Composite
	sigRoute        *walk.CheckBox
	sigGateway      *walk.CheckBox
	sigTCP          *walk.CheckBox
	sigDNS          *walk.CheckBox
	netTargets      *walk.LineEdit

	config conf.Config
}

func runReconnectSettingsDialog(owner walk.Form, tunnel *manager.Tunnel) *conf.Config {
	if tunnel == nil {
		return nil
	}
	dlg, err := newReconnectSettingsDialog(owner, tunnel)
	if showError(err, owner) {
		return nil
	}
	if dlg.Run() == walk.DlgCmdOK {
		return &dlg.config
	}
	return nil
}

func newReconnectSettingsDialog(owner walk.Form, tunnel *manager.Tunnel) (*reconnectSettingsDialog, error) {
	var err error
	var disposables walk.Disposables
	defer disposables.Treat()

	dlg := new(reconnectSettingsDialog)
	if dlg.config, err = tunnel.StoredConfig(); err != nil {
		return nil, err
	}
	setting := settingsFromConfig(&dlg.config)

	if dlg.Dialog, err = walk.NewDialog(owner); err != nil {
		return nil, err
	}
	disposables.Add(dlg)
	dlg.SetTitle(l18n.Sprintf("Reconnect settings – %s", tunnel.Name))
	dlg.SetIcon(owner.Icon())
	if icon, err := loadSystemIcon("imageres", -114, 32); err == nil {
		dlg.SetIcon(icon)
	}
	layout := walk.NewGridLayout()
	layout.SetSpacing(6)
	layout.SetMargins(walk.Margins{10, 10, 10, 10})
	layout.SetColumnStretchFactor(1, 3)
	dlg.SetLayout(layout)
	dlg.SetMinMaxSize(walk.Size{580, 340}, walk.Size{0, 0})

	enabled, err := walk.NewCheckBox(dlg)
	if err != nil {
		return nil, err
	}
	layout.SetRange(enabled, walk.Rectangle{0, 0, 2, 1})
	enabled.SetText(l18n.Sprintf("&Reconnect automatically if the endpoint address changes"))
	enabled.SetToolTipText(l18n.Sprintf("Applies to this tunnel only, and is stored in its configuration as AutoReconnect. The tunnel service reads it, so changing it restarts the tunnel."))
	dlg.enabled = enabled

	row := 1
	for _, item := range []struct {
		caption string
		tooltip string
		target  **walk.LineEdit
	}{
		{l18n.Sprintf("Probe &target:"), l18n.Sprintf("Something inside the tunnel that answers, such as 10.122.10.1:80, optionally with a path for the HTTP method, such as 10.122.10.1:80/healthz. Leave it empty to judge the tunnel by handshake age instead."), &dlg.target},
		{l18n.Sprintf("Probe &interval (seconds):"), l18n.Sprintf("How often the tunnel service probes. Empty means %d.", int(reconnect.DefaultInterval.Seconds())), &dlg.interval},
		{l18n.Sprintf("Probe &timeout (seconds):"), l18n.Sprintf("How long a single probe may take before it counts as a failure. Empty means %d; it is capped at the interval.", int(reconnect.DefaultTimeout.Seconds())), &dlg.timeout},
		{l18n.Sprintf("Failures &tolerated:"), l18n.Sprintf("How many probes in a row may fail before the service re-resolves the endpoint. Empty means %d.", reconnect.DefaultThreshold), &dlg.threshold},
		{l18n.Sprintf("&Webhook:"), l18n.Sprintf("Optional URL that receives a text message whenever the tunnel is declared down, recovers, or fails to recover."), &dlg.webhook},
	} {
		label, err := walk.NewTextLabel(dlg)
		if err != nil {
			return nil, err
		}
		label.SetTextAlignment(walk.AlignHNearVCenter)
		label.SetText(item.caption)
		layout.SetRange(label, walk.Rectangle{0, row, 1, 1})

		value, err := walk.NewLineEdit(dlg)
		if err != nil {
			return nil, err
		}
		value.SetToolTipText(item.tooltip)
		layout.SetRange(value, walk.Rectangle{1, row, 1, 1})
		*item.target = value
		row++
	}

	methodLabel, err := walk.NewTextLabel(dlg)
	if err != nil {
		return nil, err
	}
	methodLabel.SetTextAlignment(walk.AlignHNearVCenter)
	methodLabel.SetText(l18n.Sprintf("Probe &method:"))
	layout.SetRange(methodLabel, walk.Rectangle{0, row, 1, 1})

	if dlg.method, err = walk.NewComboBox(dlg); err != nil {
		return nil, err
	}
	layout.SetRange(dlg.method, walk.Rectangle{1, row, 1, 1})
	if err := dlg.method.SetModel([]string{
		l18n.Sprintf("HTTP request (any answer counts)"),
		l18n.Sprintf("TCP connection"),
	}); err != nil {
		return nil, err
	}
	if setting.method == reconnect.MethodTCP {
		dlg.method.SetCurrentIndex(1)
	} else {
		dlg.method.SetCurrentIndex(0)
	}
	row++

	netLabel, err := walk.NewTextLabel(dlg)
	if err != nil {
		return nil, err
	}
	netLabel.SetTextAlignment(walk.AlignHNearVCenter)
	netLabel.SetText(l18n.Sprintf("&Network check:"))
	layout.SetRange(netLabel, walk.Rectangle{0, row, 1, 1})

	if dlg.netCheck, err = walk.NewComboBox(dlg); err != nil {
		return nil, err
	}
	layout.SetRange(dlg.netCheck, walk.Rectangle{1, row, 1, 1})
	if err := dlg.netCheck.SetModel([]string{
		l18n.Sprintf("On, only stop when every check fails (recommended)"),
		l18n.Sprintf("On, stop as soon as one check fails"),
		l18n.Sprintf("Off, always keep trying"),
	}); err != nil {
		return nil, err
	}
	dlg.netCheck.SetToolTipText(l18n.Sprintf("Before recovering the tunnel, the service asks whether this machine has a network at all: the routing table, a ping to the gateway, a TCP connection to a public address and a DNS query, all of them without using the tunnel. Which of them run is chosen with the checkboxes below. While the machine is offline there is nothing to recover, and the attempts only waste lookups and burn through the escalation; the tunnel is rebuilt the moment the network returns. Stored as ReconnectNetCheck."))
	switch setting.netMode {
	case reconnect.NetCheckOff:
		dlg.netCheck.SetCurrentIndex(2)
	case reconnect.NetCheckAny:
		dlg.netCheck.SetCurrentIndex(1)
	default:
		dlg.netCheck.SetCurrentIndex(0)
	}
	row++

	signalsLabel, err := walk.NewTextLabel(dlg)
	if err != nil {
		return nil, err
	}
	signalsLabel.SetTextAlignment(walk.AlignHNearVCenter)
	signalsLabel.SetText(l18n.Sprintf("Checks to &use:"))
	layout.SetRange(signalsLabel, walk.Rectangle{0, row, 1, 1})

	// A two-column grid keeps the four labels short without stretching the
	// dialog wider than the rest of its rows need.
	signals, err := walk.NewComposite(dlg)
	if err != nil {
		return nil, err
	}
	dlg.netSignalsGroup = signals
	layout.SetRange(signals, walk.Rectangle{1, row, 1, 1})
	signalsLayout := walk.NewGridLayout()
	signals.SetLayout(signalsLayout)
	signalsLayout.SetMargins(walk.Margins{})
	signalsLayout.SetSpacing(2)
	for i, item := range []struct {
		caption string
		box     **walk.CheckBox
	}{
		{l18n.Sprintf("&Routing table"), &dlg.sigRoute},
		{l18n.Sprintf("&Gateway ping"), &dlg.sigGateway},
		{l18n.Sprintf("TC&P connection"), &dlg.sigTCP},
		{l18n.Sprintf("&DNS query"), &dlg.sigDNS},
	} {
		box, err := walk.NewCheckBox(signals)
		if err != nil {
			return nil, err
		}
		box.SetText(item.caption)
		signalsLayout.SetRange(box, walk.Rectangle{i % 2, i / 2, 1, 1})
		*item.box = box
	}
	signals.SetToolTipText(l18n.Sprintf("Which of the checks run when the network is tested: the routing table, a ping to the gateway, a TCP connection to a public address and a DNS query. At least one has to stay selected. Stored as ReconnectNetCheckSignals."))
	row++

	targetsLabel, err := walk.NewTextLabel(dlg)
	if err != nil {
		return nil, err
	}
	targetsLabel.SetTextAlignment(walk.AlignHNearVCenter)
	targetsLabel.SetText(l18n.Sprintf("TCP check &targets:"))
	layout.SetRange(targetsLabel, walk.Rectangle{0, row, 1, 1})

	if dlg.netTargets, err = walk.NewLineEdit(dlg); err != nil {
		return nil, err
	}
	layout.SetRange(dlg.netTargets, walk.Rectangle{1, row, 1, 1})
	// The built-in set is spelled out rather than just mentioned, so that the
	// user can see what leaving the field empty actually buys them. It is
	// spelled out from the constant itself, so the hint and the behaviour can
	// never drift apart. The wording also says which checks need targets at
	// all: exactly one of the four, the TCP connection. The other three take
	// nothing from this dialog — the routing table and the gateway come from
	// the system, and the DNS query has its own built-in resolver set — and
	// the checks all run at once, so there is no ordering to choose.
	dlg.netTargets.SetToolTipText(l18n.Sprintf("Addresses for the TCP connection check only, comma-separated, such as 223.5.5.5:443, 1.1.1.1:443. A bare address means port 443. Leave it empty to use the built-in set: %s. The other checks need no addresses here: the routing table and the gateway come from your network adapters and the DNS check uses its own built-in resolvers. All checks run at the same time, so there is no order to pick. Stored as ReconnectNetCheckTargets.",
		strings.Join(reconnect.DefaultNetCheckTargets, ", ")))
	row++

	// Fill the text fields, leaving a field empty when its value is still the
	// default, so that "empty means default" stays visible.
	dlg.enabled.SetChecked(setting.enabled)
	dlg.target.SetText(dlg.config.Interface.ReconnectProbe)
	if dlg.config.Interface.ReconnectInterval > 0 {
		dlg.interval.SetText(strconv.Itoa(int(dlg.config.Interface.ReconnectInterval)))
	} else {
		_ = dlg.interval.SetCueBanner(strconv.Itoa(int(reconnect.DefaultInterval.Seconds())))
	}
	if dlg.config.Interface.ReconnectTimeout > 0 {
		dlg.timeout.SetText(strconv.Itoa(int(dlg.config.Interface.ReconnectTimeout)))
	} else {
		_ = dlg.timeout.SetCueBanner(strconv.Itoa(int(reconnect.DefaultTimeout.Seconds())))
	}
	if dlg.config.Interface.ReconnectThreshold > 0 {
		dlg.threshold.SetText(strconv.Itoa(int(dlg.config.Interface.ReconnectThreshold)))
	} else {
		_ = dlg.threshold.SetCueBanner(strconv.Itoa(reconnect.DefaultThreshold))
	}
	dlg.webhook.SetText(dlg.config.Interface.ReconnectWebhook)
	dlg.netTargets.SetText(dlg.config.Interface.ReconnectNetCheckTargets)
	// The checkboxes read the stored subset; anything the parser would refuse
	// (it cannot get here) or an empty value falls back to all four checked,
	// which is what empty means.
	if selected, err := reconnect.ParseSignalSet(setting.netSignals); err == nil && len(selected) > 0 {
		dlg.sigRoute.SetChecked(selected[reconnect.SignalRoute])
		dlg.sigGateway.SetChecked(selected[reconnect.SignalGateway])
		dlg.sigTCP.SetChecked(selected[reconnect.SignalTCP])
		dlg.sigDNS.SetChecked(selected[reconnect.SignalDNS])
	} else {
		dlg.sigRoute.SetChecked(true)
		dlg.sigGateway.SetChecked(true)
		dlg.sigTCP.SetChecked(true)
		dlg.sigDNS.SetChecked(true)
	}
	// Editing the check-only controls while the check is off would look like
	// it would do something, so they follow the dropdown instead.
	dlg.netCheck.CurrentIndexChanged().Attach(dlg.updateNetControls)
	dlg.updateNetControls()

	buttons, err := walk.NewComposite(dlg)
	if err != nil {
		return nil, err
	}
	layout.SetRange(buttons, walk.Rectangle{0, row, 2, 1})
	buttons.SetLayout(walk.NewHBoxLayout())
	buttons.Layout().SetMargins(walk.Margins{})

	walk.NewHSpacer(buttons)
	saveButton, err := walk.NewPushButton(buttons)
	if err != nil {
		return nil, err
	}
	saveButton.SetText(l18n.Sprintf("&Save"))
	saveButton.Clicked().Attach(dlg.onSave)
	cancelButton, err := walk.NewPushButton(buttons)
	if err != nil {
		return nil, err
	}
	cancelButton.SetText(l18n.Sprintf("Cancel"))
	cancelButton.Clicked().Attach(dlg.Cancel)
	dlg.SetCancelButton(cancelButton)
	dlg.SetDefaultButton(saveButton)

	disposables.Spare()
	return dlg, nil
}

// updateNetControls enables the network-check-only controls exactly while the
// check itself is on. Saving values they hold while it is off is still
// allowed — they keep what the user entered — but the greyed-out state says
// that nothing will act on them until the check is turned back on.
func (dlg *reconnectSettingsDialog) updateNetControls() {
	on := dlg.netCheck.CurrentIndex() != 2
	dlg.netSignalsGroup.SetEnabled(on)
	dlg.netTargets.SetEnabled(on)
}

func (dlg *reconnectSettingsDialog) onSave() {
	interval, err := parseOptionalNumber(dlg.interval.Text(), 1, 65535)
	if err != nil {
		showWarningCustom(dlg, l18n.Sprintf("Invalid probe interval"), err.Error())
		return
	}
	timeout, err := parseOptionalNumber(dlg.timeout.Text(), 1, 65535)
	if err != nil {
		showWarningCustom(dlg, l18n.Sprintf("Invalid probe timeout"), err.Error())
		return
	}
	threshold, err := parseOptionalNumber(dlg.threshold.Text(), 1, 65535)
	if err != nil {
		showWarningCustom(dlg, l18n.Sprintf("Invalid failure threshold"), err.Error())
		return
	}
	target := strings.TrimSpace(dlg.target.Text())
	if target != "" {
		if err := conf.ValidateProbeTarget(target); err != nil {
			showWarningCustom(dlg, l18n.Sprintf("Invalid probe target"), err.Error())
			return
		}
	}

	cfg := dlg.config
	cfg.Interface.AutoReconnectOff = !dlg.enabled.Checked()
	if dlg.method.CurrentIndex() == 1 {
		cfg.Interface.ReconnectMethod = string(reconnect.MethodTCP)
	} else {
		cfg.Interface.ReconnectMethod = string(reconnect.MethodHTTP)
	}
	cfg.Interface.ReconnectProbe = target
	cfg.Interface.ReconnectInterval = interval
	cfg.Interface.ReconnectTimeout = timeout
	cfg.Interface.ReconnectThreshold = threshold
	cfg.Interface.ReconnectWebhook = strings.TrimSpace(dlg.webhook.Text())
	switch dlg.netCheck.CurrentIndex() {
	case 2:
		// "Off" has to be written out explicitly: an absent key means the
		// default, which is on.
		cfg.Interface.ReconnectNetCheck = reconnect.NetCheckOff
	case 1:
		cfg.Interface.ReconnectNetCheck = reconnect.NetCheckAny
	default:
		cfg.Interface.ReconnectNetCheck = ""
	}
	targets := joinTargets(dlg.netTargets.Text())
	if targets != "" {
		if err := conf.ValidateNetCheckTargets(targets); err != nil {
			showWarningCustom(dlg, l18n.Sprintf("Invalid network check targets"), err.Error())
			return
		}
	}
	cfg.Interface.ReconnectNetCheckTargets = targets

	// The selection is built in the canonical order the parser normalises
	// into, so what is stored reads the same way a hand-edited file would.
	var chosen []string
	if dlg.sigRoute.Checked() {
		chosen = append(chosen, reconnect.SignalRoute)
	}
	if dlg.sigGateway.Checked() {
		chosen = append(chosen, reconnect.SignalGateway)
	}
	if dlg.sigTCP.Checked() {
		chosen = append(chosen, reconnect.SignalTCP)
	}
	if dlg.sigDNS.Checked() {
		chosen = append(chosen, reconnect.SignalDNS)
	}
	if dlg.netCheck.CurrentIndex() != 2 && len(chosen) == 0 {
		showWarningCustom(dlg, l18n.Sprintf("Invalid network check selection"), l18n.Sprintf("Select at least one check to run, or switch the network check off."))
		return
	}
	// All four selected is the default, which stores as nothing at all, so
	// that a configuration that never restricted the checks stays clean.
	signals := ""
	if len(chosen) > 0 && len(chosen) < 4 {
		signals = strings.Join(chosen, ", ")
	}
	if err := conf.ValidateNetCheckSignals(signals); err != nil {
		showWarningCustom(dlg, l18n.Sprintf("Invalid network check selection"), err.Error())
		return
	}
	cfg.Interface.ReconnectNetCheckSignals = signals

	dlg.config = cfg
	dlg.Accept()
}

// parseOptionalNumber reads a field that is allowed to be empty, in which case
// the setting keeps its default.
func parseOptionalNumber(text string, min, max int) (uint16, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, nil
	}
	value, err := strconv.Atoi(text)
	if err != nil {
		return 0, errors.New(l18n.Sprintf("‘%s’ is not a whole number", text))
	}
	if value < min || value > max {
		return 0, errors.New(l18n.Sprintf("The value has to be between %d and %d", min, max))
	}
	return uint16(value), nil
}
