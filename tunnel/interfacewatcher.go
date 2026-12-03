/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package tunnel

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/conf"
	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/services"
	"golang.zx2c4.com/wireguard/windows/tunnel/firewall"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type interfaceWatcherError struct {
	serviceError services.Error
	err          error
}

type interfaceWatcherEvent struct {
	luid   winipcfg.LUID
	family winipcfg.AddressFamily
}

type interfaceWatcher struct {
	errors  chan interfaceWatcherError
	started chan winipcfg.AddressFamily

	conf    *conf.Config
	adapter *driver.Adapter
	luid    winipcfg.LUID

	setupMutex sync.Mutex
	// running marks the point after which a setup failure stops being fatal.
	// destroyed stops the retry loop when the service is shutting down, and
	// retrying/inRetry keep it to one loop at a time.
	running                 bool
	destroyed               bool
	retrying                bool
	inRetry                 bool
	interfaceChangeCallback winipcfg.ChangeCallback
	changeCallbacks4        []winipcfg.ChangeCallback
	changeCallbacks6        []winipcfg.ChangeCallback
	storedEvents            []interfaceWatcherEvent
	watchdog                *time.Timer
}

// setup applies one address family's configuration and reports whether it
// landed. What a failure means is decided by fail(), not here.
func (iw *interfaceWatcher) setup(family winipcfg.AddressFamily) bool {
	iw.watchdog.Stop()
	var changeCallbacks *[]winipcfg.ChangeCallback
	var ipversion string
	if family == windows.AF_INET {
		changeCallbacks = &iw.changeCallbacks4
		ipversion = "v4"
	} else if family == windows.AF_INET6 {
		changeCallbacks = &iw.changeCallbacks6
		ipversion = "v6"
	} else {
		return true
	}
	if len(*changeCallbacks) != 0 {
		for _, cb := range *changeCallbacks {
			cb.Unregister()
		}
		*changeCallbacks = nil
	}
	var err error

	if iw.conf.Interface.MTU == 0 {
		log.Printf("Monitoring MTU of default %s routes", ipversion)
		*changeCallbacks, err = monitorMTU(family, iw.luid)
		if err != nil {
			iw.fail(services.ErrorMonitorMTUChanges, err)
			return false
		}
	}

	log.Printf("Setting device %s addresses", ipversion)
	err = configureInterface(family, iw.conf, iw.luid)
	if err != nil {
		iw.fail(services.ErrorSetNetConfig, err)
		return false
	}
	evaluateDynamicPitfalls(family, iw.conf, iw.luid)

	// The service only needs one of these to announce that it is running, and
	// a blocking send from a retry would deadlock against a reader that is no
	// longer reading.
	select {
	case iw.started <- family:
	default:
	}
	return true
}

// fail reports a failed interface setup.
//
// During startup that is fatal, and it should be: there is no tunnel to keep and
// half a tunnel is worse than none. After the tunnel is up it must not be, and
// the difference is exactly the one between a client that survives a bad network
// change and one that has to be reconnected by hand. Configuring the adapter is
// the most fragile thing this service does — addresses, routes, metric, MTU and
// DNS, each of them a syscall into a network stack that is being rearranged
// underneath it — and a link that comes and goes can make one of them fail
// transiently. Exiting over that throws away a working tunnel service, and
// nothing used to restart it: the tunnel stayed down until somebody clicked
// connect.
//
// So after startup the failure is logged and retried here, while the reconnect
// watchdog keeps re-asserting the same configuration from its own side.
func (iw *interfaceWatcher) fail(serviceError services.Error, err error) {
	if !iw.running {
		iw.errors <- interfaceWatcherError{serviceError: serviceError, err: err}
		return
	}
	journalf("Auto-reconnect: %v: %v (the tunnel stays up and the interface configuration will be retried)", serviceError, err)
	if iw.retrying || iw.inRetry {
		return
	}
	iw.retrying = true
	go iw.retrySetup()
}

// retrySetup re-applies both families until they land, backing off from two
// seconds to five minutes. It never gives up: while the network is being
// rearranged there is nothing better to do, and the backoff makes a hopeless
// case cost one syscall every five minutes.
//
// Both families are retried rather than only the one that failed, because a
// network change usually breaks them together and a second attempt is cheaper
// than a second retry loop with its own bookkeeping.
func (iw *interfaceWatcher) retrySetup() {
	defer func() {
		iw.setupMutex.Lock()
		iw.retrying = false
		iw.setupMutex.Unlock()
	}()
	delay := 2 * time.Second
	for {
		time.Sleep(delay)
		iw.setupMutex.Lock()
		if iw.destroyed {
			iw.setupMutex.Unlock()
			return
		}
		iw.inRetry = true
		ok4 := iw.setup(windows.AF_INET)
		ok6 := iw.setup(windows.AF_INET6)
		iw.inRetry = false
		iw.setupMutex.Unlock()
		if ok4 && ok6 {
			journalf("Auto-reconnect: the interface configuration was applied on a retry")
			return
		}
		if delay < 5*time.Minute {
			delay *= 2
			if delay > 5*time.Minute {
				delay = 5 * time.Minute
			}
		}
	}
}

func watchInterface() (*interfaceWatcher, error) {
	iw := &interfaceWatcher{
		errors:  make(chan interfaceWatcherError, 2),
		started: make(chan winipcfg.AddressFamily, 4),
	}
	iw.watchdog = time.AfterFunc(time.Duration(1<<63-1), func() {
		iw.setupMutex.Lock()
		defer iw.setupMutex.Unlock()
		// Fires when the adapter's TCP/IP interface never appeared, which at
		// startup means the tunnel cannot work at all. Through fail() that is
		// fatal then, and a logged retry afterwards.
		iw.fail(services.ErrorCreateNetworkAdapter, errors.New("TCP/IP interface for adapter did not appear after one minute"))
	})
	iw.watchdog.Stop()
	var err error
	iw.interfaceChangeCallback, err = winipcfg.RegisterInterfaceChangeCallback(func(notificationType winipcfg.MibNotificationType, iface *winipcfg.MibIPInterfaceRow) {
		iw.setupMutex.Lock()
		defer iw.setupMutex.Unlock()

		if notificationType != winipcfg.MibAddInstance {
			return
		}
		if iw.luid == 0 {
			iw.storedEvents = append(iw.storedEvents, interfaceWatcherEvent{iface.InterfaceLUID, iface.Family})
			return
		}
		if iface.InterfaceLUID != iw.luid {
			return
		}
		iw.setup(iface.Family)

		if state, err := iw.adapter.AdapterState(); err == nil && state == driver.AdapterStateDown {
			log.Println("Reinitializing adapter configuration")
			// The reconnect watchdog rewrites endpoints in the same config, so
			// serialise the two writers.
			configMutationLock.Lock()
			err = iw.adapter.SetConfiguration(iw.conf.ToDriverConfiguration())
			configMutationLock.Unlock()
			if err != nil {
				log.Println(fmt.Errorf("%v: %w", services.ErrorDeviceSetConfig, err))
			}
			err = iw.adapter.SetAdapterState(driver.AdapterStateUp)
			if err != nil {
				log.Println(fmt.Errorf("%v: %w", services.ErrorDeviceBringUp, err))
			}
		}
	})
	if err != nil {
		return nil, fmt.Errorf("unable to register interface change callback: %w", err)
	}
	return iw, nil
}

func (iw *interfaceWatcher) Configure(adapter *driver.Adapter, conf *conf.Config, luid winipcfg.LUID) {
	iw.setupMutex.Lock()
	defer iw.setupMutex.Unlock()
	iw.watchdog.Reset(time.Minute)

	iw.adapter, iw.conf, iw.luid = adapter, conf, luid
	for _, event := range iw.storedEvents {
		if event.luid == luid {
			iw.setup(event.family)
		}
	}
	iw.storedEvents = nil
	// Only now is a setup failure a transient one. Setting this before the
	// replay above would turn a genuinely broken startup — no addresses on the
	// adapter, which is exactly what the replay is there to apply — into a
	// logged warning and a retry loop, and the service would announce itself as
	// running with an interface that carries nothing.
	iw.running = true
}

// Reassert re-applies everything about the interface that is not the peer
// configuration: the adapter state, the addresses, the routes, the metric, the
// MTU and the DNS servers.
//
// It exists for one situation. A client machine that loses its network for long
// enough can come back with the interface layer damaged rather than the tunnel:
// Windows deconfigures addresses on an adapter whose network went away, the
// adapter can be left down, and the routing table is rebuilt around it. The
// watchdog's own ladder only ever rewrites peer configuration, so in that state
// it reports success on every attempt while nothing can possibly pass traffic.
// Re-running what startup runs, once, when the network is known to be back, is
// the repair.
func (iw *interfaceWatcher) Reassert() error {
	iw.setupMutex.Lock()
	defer iw.setupMutex.Unlock()
	if iw.adapter == nil || iw.conf == nil || iw.luid == 0 {
		return errors.New("the interface is not configured yet")
	}
	state, err := iw.adapter.AdapterState()
	if err != nil {
		return fmt.Errorf("unable to read the adapter state: %w", err)
	}
	if state != driver.AdapterStateUp {
		journalf("Auto-reconnect: the adapter was in state %d, bringing it back up", state)
		if err := iw.adapter.SetAdapterState(driver.AdapterStateUp); err != nil {
			return fmt.Errorf("unable to bring the adapter up: %w", err)
		}
	}
	var firstErr error
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		if err := configureInterface(family, iw.conf, iw.luid); err != nil {
			journalf("Auto-reconnect: re-applying the interface configuration failed: %v", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (iw *interfaceWatcher) Destroy() {
	iw.setupMutex.Lock()
	iw.destroyed = true
	iw.watchdog.Stop()
	changeCallbacks4 := iw.changeCallbacks4
	changeCallbacks6 := iw.changeCallbacks6
	interfaceChangeCallback := iw.interfaceChangeCallback
	luid := iw.luid
	iw.setupMutex.Unlock()

	if interfaceChangeCallback != nil {
		interfaceChangeCallback.Unregister()
	}
	for _, cb := range changeCallbacks4 {
		cb.Unregister()
	}
	for _, cb := range changeCallbacks6 {
		cb.Unregister()
	}

	iw.setupMutex.Lock()
	if interfaceChangeCallback == iw.interfaceChangeCallback {
		iw.interfaceChangeCallback = nil
	}
	for len(changeCallbacks4) > 0 && len(iw.changeCallbacks4) > 0 {
		iw.changeCallbacks4 = iw.changeCallbacks4[1:]
		changeCallbacks4 = changeCallbacks4[1:]
	}
	for len(changeCallbacks6) > 0 && len(iw.changeCallbacks6) > 0 {
		iw.changeCallbacks6 = iw.changeCallbacks6[1:]
		changeCallbacks6 = changeCallbacks6[1:]
	}
	if luid != 0 && iw.luid == luid {
		// It seems that the Windows networking stack doesn't like it when we destroy interfaces that have active
		// routes, so to be certain, just remove everything before destroying.
		luid.FlushRoutes(windows.AF_INET)
		luid.FlushIPAddresses(windows.AF_INET)
		luid.FlushDNS(windows.AF_INET)
		luid.FlushRoutes(windows.AF_INET6)
		luid.FlushIPAddresses(windows.AF_INET6)
		luid.FlushDNS(windows.AF_INET6)
	}
	firewall.DisableFirewall()
	iw.setupMutex.Unlock()
}
