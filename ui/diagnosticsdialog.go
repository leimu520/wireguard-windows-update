/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package ui

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/lxn/walk"

	"golang.zx2c4.com/wireguard/windows/conf"
	"golang.zx2c4.com/wireguard/windows/l18n"
)

const (
	// diagnosticsViewLines and diagnosticsViewBytes bound what is read into
	// memory. The file is capped at 5 MiB, but a viewer that has to scroll
	// through months of history is not useful: the recent past is what answers
	// "what just happened", and the whole file is one right-click away.
	diagnosticsViewLines = 500
	diagnosticsViewBytes = 256 << 10
	// diagnosticsRefresh is how often the view re-reads the file while the
	// dialog is open. The tunnel writes a handful of lines a minute at most, so
	// two seconds is comfortably fresh without touching the disk for nothing.
	diagnosticsRefresh = 2 * time.Second
)

// diagnosticsDialog shows this feature's own log file.
//
// It exists because the file is only useful if it can be reached from the place
// where the problem is noticed: the tunnel check status dialog already says
// whether the tunnel is up and what the service is doing about it, so the next
// question — "and what did it do during the last outage" — should be one click
// away rather than "find Program Files, open an ACL-protected folder".
type diagnosticsDialog struct {
	*walk.Dialog
	tunnelName string
	path       string
	view       *walk.TextEdit
	status     *walk.TextLabel

	stopOnce sync.Once
	stop     chan struct{}
}

func runDiagnosticsDialog(owner walk.Form, tunnelName string) {
	dlg, err := newDiagnosticsDialog(owner, tunnelName)
	if showError(err, owner) {
		return
	}
	dlg.Run()
}

func newDiagnosticsDialog(owner walk.Form, tunnelName string) (*diagnosticsDialog, error) {
	var err error
	var disposables walk.Disposables
	defer disposables.Treat()

	dlg := &diagnosticsDialog{
		tunnelName: tunnelName,
		stop:       make(chan struct{}),
	}
	if dlg.path, err = conf.DiagnosticsFile(tunnelName, false); err != nil {
		return nil, err
	}
	if dlg.Dialog, err = walk.NewDialog(owner); err != nil {
		return nil, err
	}
	disposables.Add(dlg)
	dlg.SetTitle(l18n.Sprintf("Feature log – %s", tunnelName))
	dlg.SetIcon(owner.Icon())
	if icon, err := loadSystemIcon("imageres", -114, 32); err == nil {
		dlg.SetIcon(icon)
	}
	dlg.SetLayout(walk.NewVBoxLayout())
	dlg.SetMinMaxSize(walk.Size{680, 460}, walk.Size{0, 0})

	if dlg.view, err = walk.NewTextEdit(dlg); err != nil {
		return nil, err
	}
	dlg.view.SetReadOnly(true)
	// A log is read column-wise; a proportional font makes that impossible.
	if font, err := walk.NewFont("Consolas", 9, 0); err == nil {
		dlg.view.SetFont(font)
	}

	if dlg.status, err = walk.NewTextLabel(dlg); err != nil {
		return nil, err
	}
	dlg.status.SetText(l18n.Sprintf("Reading %s…", dlg.path))

	buttons, err := walk.NewComposite(dlg)
	if err != nil {
		return nil, err
	}
	buttons.SetLayout(walk.NewHBoxLayout())
	buttons.Layout().SetMargins(walk.Margins{})

	revealButton, err := walk.NewPushButton(buttons)
	if err != nil {
		return nil, err
	}
	revealButton.SetText(l18n.Sprintf("Show &in folder"))
	revealButton.Clicked().Attach(dlg.reveal)

	refreshButton, err := walk.NewPushButton(buttons)
	if err != nil {
		return nil, err
	}
	refreshButton.SetText(l18n.Sprintf("&Refresh"))
	refreshButton.Clicked().Attach(dlg.reload)

	if copyButton, err := walk.NewPushButton(buttons); err == nil {
		copyButton.SetText(l18n.Sprintf("&Copy all"))
		copyButton.Clicked().Attach(func() {
			walk.Clipboard().SetText(dlg.view.Text())
		})
	}

	walk.NewHSpacer(buttons)
	closeButton, err := walk.NewPushButton(buttons)
	if err != nil {
		return nil, err
	}
	closeButton.SetText(l18n.Sprintf("Close"))
	closeButton.Clicked().Attach(dlg.Cancel)
	dlg.SetCancelButton(closeButton)

	dlg.Starting().Attach(func() { go dlg.run() })
	dlg.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		dlg.stopOnce.Do(func() { close(dlg.stop) })
	})

	disposables.Spare()
	return dlg, nil
}

func (dlg *diagnosticsDialog) closing() bool {
	select {
	case <-dlg.stop:
		return true
	default:
		return false
	}
}

func (dlg *diagnosticsDialog) run() {
	dlg.reload()
	ticker := time.NewTicker(diagnosticsRefresh)
	defer ticker.Stop()
	for {
		select {
		case <-dlg.stop:
			return
		case <-ticker.C:
			dlg.reload()
		}
	}
}

func (dlg *diagnosticsDialog) reload() {
	text, err := tailTextFile(dlg.path, diagnosticsViewBytes, diagnosticsViewLines)
	info, statErr := os.Stat(dlg.path)
	if dlg.closing() {
		return
	}
	dlg.Synchronize(func() {
		if dlg.closing() || !dlg.Visible() {
			return
		}
		switch {
		case err != nil && os.IsNotExist(err):
			dlg.view.SetText(l18n.Sprintf("There is no log file yet. The tunnel service creates it when the tunnel starts."))
			dlg.status.SetText(dlg.path)
			return
		case err != nil:
			dlg.view.SetText(l18n.Sprintf("Unable to read the log file: %v", err))
			dlg.status.SetText(dlg.path)
			return
		}
		// Only touch the text when it changed, so that the caret and the scroll
		// position survive the refresh.
		if dlg.view.Text() != text {
			dlg.view.SetText(text)
			end := dlg.view.TextLength()
			dlg.view.SetTextSelection(end, end)
			dlg.view.ScrollToCaret()
		}
		if statErr == nil {
			dlg.status.SetText(fmt.Sprintf("%s   •   %s   •   %s",
				dlg.path,
				conf.Bytes(info.Size()).String(),
				info.ModTime().Format("2006-01-02 15:04:05")))
		} else {
			dlg.status.SetText(dlg.path)
		}
	})
}

func (dlg *diagnosticsDialog) reveal() {
	if _, err := os.Stat(dlg.path); err != nil {
		walk.MsgBox(dlg, l18n.Sprintf("Feature log"),
			l18n.Sprintf("There is no log file yet. The tunnel service creates it when the tunnel starts."),
			walk.MsgBoxIconInformation)
		return
	}
	if err := exec.Command("explorer.exe", "/select,"+dlg.path).Start(); err != nil {
		showError(err, dlg)
	}
}

// tailTextFile returns at most maxLines lines from the end of path, reading at
// most maxBytes. Reading the tail rather than the file keeps a 5 MiB log from
// costing 5 MiB of memory in a dialog that shows the last screenful anyway.
func tailTextFile(path string, maxBytes int64, maxLines int) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	start := int64(0)
	if info.Size() > maxBytes {
		start = info.Size() - maxBytes
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return "", err
	}
	data, err := io.ReadAll(file)
	if err != nil {
		return "", err
	}
	text := string(data)
	if start > 0 {
		// The first line is almost certainly cut in half.
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			text = text[i+1:]
		}
	}
	lines := strings.Split(strings.TrimRight(text, "\r\n"), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\r\n"), nil
}
