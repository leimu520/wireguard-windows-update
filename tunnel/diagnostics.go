/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package tunnel

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"golang.zx2c4.com/wireguard/windows/conf"
)

// The diagnostics journal is a plain text file, one line per decision, written
// by the tunnel service next to the ring log.
//
// It exists because the ring log answers a different question than the one
// people ask after an outage. The ring is a 2048-line buffer shared by the
// manager and every tunnel, fed by the driver as well, so a long outage pushes
// its own beginnings out of it; and the Data directory carries a protected DACL
// that leaves an ordinary user unable to read the file at all. What is left is
// a GUI tab that has to be open on that machine while the evidence still
// exists.
//
// So this file is deliberately narrow: appended to, size-bounded, readable by
// ordinary users, and containing only the events that describe what the
// watchdog decided and why — not the driver chatter that fills the ring.
const (
	// diagnosticsReadLimit is the size at which the journal is rotated: 5 MiB of
	// text, one line per decision, at well under 200 bytes a line. That is tens
	// of thousands of decisions, which outlives any outage by months. When it
	// fills up the file becomes <name>.log.1 and a new one starts, so the disk
	// never holds more than about 10 MiB across both generations.
	diagnosticsReadLimit = 5 << 20
	// diagnosticsExistenceCheck is how many lines pass between two looks at
	// whether the file still exists on disk.
	diagnosticsExistenceCheck = 32
	// diagnosticsSDDL grants SYSTEM and Administrators full control and builtin
	// Users read access. It is applied explicitly because the directory's DACL
	// is protected and inherits down only the first two.
	diagnosticsSDDL = "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"
)

// journal is this process's diagnostics file. There is exactly one tunnel per
// tunnel-service process, so a package-level handle is honest rather than
// clever: every part of the feature writes through it without threading a
// parameter through the interface watcher, the watchdog and the service.
var journal *diagnostics

type diagnostics struct {
	mu         sync.Mutex
	file       *os.File
	path       string
	size       int64
	sinceCheck int
	// nextRotate is the size at which a rotation is attempted. It moves forward
	// when a rotation fails, so a file the process cannot rotate does not turn
	// every subsequent line into another attempt and another log message.
	nextRotate int64
	// closed makes Close final: without it the reopen-on-nil path would happily
	// recreate the file for any line written after shutdown began.
	closed bool
}

// journalf records one line for this feature.
//
// The new-feature logs go here and nowhere else: the ring log is a 2048-line
// buffer shared with the manager and the driver, and the whole reason this file
// exists is that those lines must survive an outage. When the journal could not
// be opened the line falls back to the ring log, because losing it entirely
// would be worse than putting it in the crowded place.
func journalf(format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	if journal != nil {
		journal.write(strings.TrimPrefix(message, "Auto-reconnect: "))
		return
	}
	// The ring log is the fallback, not the destination: when the journal could
	// not be opened, a crowded line beats a lost one.
	log.Print(message)
}

// journalEvent records a structured decision event. Events are the spine of the
// file: messages explain them, they carry the state that has to be comparable
// across occurrences.
func journalEvent(event string, fields ...string) {
	journal.Event(event, fields...)
}

// openDiagnostics opens the journal for this tunnel, or returns nil when it
// cannot. A tunnel must never fail to start because its diagnostics could not
// be opened: the whole point of the file is to explain failures, not to cause
// them.
func openDiagnostics(tunnelName string) *diagnostics {
	path, err := conf.DiagnosticsFile(tunnelName, true)
	if err != nil {
		log.Printf("Unable to determine the diagnostics journal path: %v", err)
		return nil
	}
	d := &diagnostics{path: path}
	if err := d.open(); err != nil {
		log.Printf("Unable to open the diagnostics journal %s: %v", path, err)
		return nil
	}
	if info, err := d.file.Stat(); err == nil {
		d.size = info.Size()
	}
	d.nextRotate = diagnosticsReadLimit
	return d
}

func (d *diagnostics) open() error {
	file, err := os.OpenFile(d.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	if sd, err := windows.SecurityDescriptorFromString(diagnosticsSDDL); err == nil {
		if dacl, _, err := sd.DACL(); err == nil {
			// Best effort: without this the file inherits the directory's
			// SYSTEM-only policy and is useless to the person who needs it.
			_ = windows.SetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
		}
	}
	d.file = file
	return nil
}

// write appends one free-form message line, with multi-line input flattened so
// that one decision stays one line.
func (d *diagnostics) write(message string) {
	if d == nil {
		return
	}
	line := time.Now().Format("2006-01-02 15:04:05.000") + " " + strings.Join(strings.Fields(message), " ")
	d.append(line)
}

// append writes one already-formatted line and rotates when the file grew too
// large.
func (d *diagnostics) append(line string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}

	// Reopen whenever the handle is gone (a failed write, or the previous
	// rotation could not rename), so that a deleted or inaccessible file heals
	// itself at the next event instead of going quiet for the rest of the run.
	if d.file == nil {
		if err := d.open(); err != nil {
			return
		}
		d.size = 0
		if info, err := d.file.Stat(); err == nil {
			d.size = info.Size()
		}
	}

	written, err := d.file.WriteString(line + "\n")
	d.size += int64(written)
	if err != nil {
		log.Printf("Unable to write to the diagnostics journal: %v", err)
		d.file.Close()
		d.file = nil
		return
	}

	// An open handle keeps working after the file is deleted from under it
	// (Windows only drops the name), which would leave the user with no file to
	// look at. Checking from time to time costs a stat and re-creates it.
	d.sinceCheck++
	if d.sinceCheck >= diagnosticsExistenceCheck {
		d.sinceCheck = 0
		if _, err := os.Stat(d.path); err != nil {
			d.file.Close()
			d.file = nil
			if err := d.open(); err != nil {
				log.Printf("Unable to recreate the diagnostics journal %s: %v", d.path, err)
				return
			}
			d.size = 0
		}
	}

	// A zero threshold would rotate on the very first line, so treat it as
	// "not set yet" — a diagnostics value constructed by hand (tests, future
	// call sites) must not lose its first record to an uninitialised field.
	if d.nextRotate <= 0 {
		d.nextRotate = diagnosticsReadLimit
	}
	if d.size >= d.nextRotate {
		d.rotate()
	}
}

// Event appends one line. fields are alternating key/value pairs, quoted when
// they contain anything that would make the line ambiguous.
func (d *diagnostics) Event(event string, fields ...string) {
	if d == nil {
		return
	}
	// No lock here: append() takes it. Locking in both would deadlock, since
	// the mutex is not reentrant.
	line := time.Now().Format("2006-01-02 15:04:05.000") + " " + event
	for i := 0; i+1 < len(fields); i += 2 {
		line += " " + fields[i] + "=" + quoteDiagnosticValue(fields[i+1])
	}
	d.append(line)
}

// rotate moves the current journal aside and starts a fresh one. Failure leaves
// the existing file in place and keeps appending: losing the history of an old
// outage is better than losing the outage happening now.
func (d *diagnostics) rotate() {
	d.file.Close()
	d.file = nil
	// Rename does not overwrite on Windows, so the previous generation has to go
	// first. Without this the second rotation of the process would fail for
	// ever: the destination from the first one is still there.
	_ = os.Remove(d.path + ".1")
	if err := os.Rename(d.path, d.path+".1"); err != nil {
		// A rename can fail when a reader holds the file open. Reopen in append
		// mode, let the file grow, and try again later rather than on every
		// subsequent line.
		if err := d.open(); err == nil {
			d.nextRotate = d.size + diagnosticsReadLimit/2
			log.Printf("Unable to rotate the diagnostics journal %s, will try again in %d KiB: %v", d.path, diagnosticsReadLimit/2048, err)
			return
		}
		log.Printf("Unable to rotate the diagnostics journal %s: %v", d.path, err)
		return
	}
	if err := d.open(); err != nil {
		log.Printf("Unable to reopen the diagnostics journal %s: %v", d.path, err)
		return
	}
	d.size = 0
	d.nextRotate = diagnosticsReadLimit
}

func (d *diagnostics) Close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if d.file != nil {
		d.file.Close()
		d.file = nil
	}
}

// quoteDiagnosticValue keeps a value on one line and makes an empty value
// visible, so that "the field was empty" is not the same as "the field was not
// recorded".
func quoteDiagnosticValue(value string) string {
	if value == "" {
		return `""`
	}
	needsQuotes := false
	for _, r := range value {
		if r == ' ' || r == '"' || r == '=' || r == '\n' || r == '\t' || r == ',' {
			needsQuotes = true
			break
		}
	}
	if !needsQuotes {
		return value
	}
	return strconv.Quote(value)
}

// describeSeconds renders a duration for the journal without depending on
// time.Duration's exact formatting.
func describeSeconds(d time.Duration) string {
	return fmt.Sprintf("%.0fs", d.Seconds())
}
