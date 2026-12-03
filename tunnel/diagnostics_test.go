/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package tunnel

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A nil journal has to be safe to call: the tunnel must keep working when its
// diagnostics could not be opened.
func TestDiagnosticsNilIsSafe(t *testing.T) {
	var d *diagnostics
	d.Event("START", "k", "v")
	d.Close()
}

func TestDiagnosticsEventIsOneLineWithQuotedValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnostics.log")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	d := &diagnostics{file: file, path: path}
	d.Event("NETWORK-DOWN", "mode", "all", "verdict", "route=down (no default route)")
	d.Event("EXIT", "error", "")
	d.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected two lines, got %d: %q", len(lines), string(data))
	}
	if !strings.HasPrefix(lines[0], "20") || !strings.Contains(lines[0], "NETWORK-DOWN") {
		t.Fatalf("unexpected first line: %q", lines[0])
	}
	if !strings.Contains(lines[0], `verdict="route=down (no default route)"`) {
		t.Fatalf("a value with spaces must be quoted: %q", lines[0])
	}
	// An empty value has to be visible as empty, not as absent.
	if !strings.Contains(lines[1], `error=""`) {
		t.Fatalf("an empty value must still be recorded: %q", lines[1])
	}
}

// The feature's log lines must land in the journal, and the ring log's prefix
// must not travel with them: the file contains nothing else, so repeating
// "Auto-reconnect:" on every line is noise.
func TestJournalfGoesToTheJournalNotTheRing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnostics.log")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	previous := journal
	journal = &diagnostics{file: file, path: path}
	defer func() {
		journal.Close()
		journal = previous
	}()

	journalf("Auto-reconnect: the tunnel is down: %s", "probe failed")
	journalf("Auto-reconnect: multiline\nmessage stays on one line")

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected two lines, got %d: %q", len(lines), string(data))
	}
	if strings.Contains(lines[0], "Auto-reconnect:") {
		t.Fatalf("the ring prefix should be stripped: %q", lines[0])
	}
	if !strings.HasSuffix(lines[0], "the tunnel is down: probe failed") {
		t.Fatalf("unexpected line: %q", lines[0])
	}
	if !strings.HasSuffix(lines[1], "multiline message stays on one line") {
		t.Fatalf("a newline in the message must not split the line: %q", lines[1])
	}
}

// The requirement in one test: with a journal open, a feature log line reaches
// the file and NOT the shared ring log; without one, it falls back to the ring
// log rather than disappearing.
func TestJournalfKeepsTheRingLogClean(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnostics.log")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	opened := &diagnostics{file: file, path: path}
	var ring bytes.Buffer
	previousWriter := log.Writer()
	previousJournal := journal
	defer func() {
		log.SetOutput(previousWriter)
		journal = previousJournal
		opened.Close()
	}()
	log.SetOutput(&ring)

	journal = opened
	journalf("Auto-reconnect: first line")

	if ring.Len() != 0 {
		t.Fatalf("the shared log must stay clean, got %q", ring.String())
	}

	// No journal: the line has to survive somewhere.
	journal = nil
	journalf("Auto-reconnect: second line")
	if !strings.Contains(ring.String(), "second line") {
		t.Fatalf("without a journal the line must fall back to the shared log, got %q", ring.String())
	}
}

// A journal has to survive more than one rotation. The first rotation renames
// the file to .1; on Windows a rename does not overwrite, so without removing
// the previous .1 first, every rotation after the first would fail for ever and
// the "bounded file" promise would quietly become an unbounded one.
func TestDiagnosticsRotatesMoreThanOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnostics.log")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	d := &diagnostics{file: file, path: path, nextRotate: 20}
	defer d.Close()

	d.Event("FIRST", "k", "0123456789abcdef")
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("the first rotation did not produce a .1: %v", err)
	}

	// Rotate again, which requires the existing .1 to be replaced.
	d.nextRotate = 10
	d.Event("SECOND", "k", "0123456789abcdef")
	rotated, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rotated), "SECOND") {
		t.Fatalf("the second rotation must replace .1, got %q", string(rotated))
	}
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(current), "SECOND") {
		t.Fatalf("the new file must start empty, got %q", string(current))
	}
}

// Close has to be final: the reopen-on-missing-handle path must not resurrect
// the file when the service is shutting down.
func TestDiagnosticsCloseIsFinal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "diagnostics.log")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	previous := journal
	journal = &diagnostics{file: file, path: path}
	defer func() { journal = previous }()

	journal.Close()
	journalf("Auto-reconnect: written after shutdown")
	journalEvent("AFTER-SHUTDOWN")

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 0 {
		t.Fatalf("nothing may be written after Close, got %q", string(data))
	}
}
