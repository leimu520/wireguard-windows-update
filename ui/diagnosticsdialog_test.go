/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeLines(t *testing.T, count int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "diagnostics.log")
	var builder strings.Builder
	for i := 0; i < count; i++ {
		fmt.Fprintf(&builder, "2026-12-01 13:00:%02d.000 line %d\n", i%60, i)
	}
	if err := os.WriteFile(path, []byte(builder.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTailTextFileKeepsTheLastLines(t *testing.T) {
	path := writeLines(t, 1000)
	text, err := tailTextFile(path, diagnosticsViewBytes, 10)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(text, "\r\n")
	if len(lines) != 10 {
		t.Fatalf("expected 10 lines, got %d", len(lines))
	}
	if !strings.HasSuffix(lines[len(lines)-1], "line 999") {
		t.Fatalf("the newest line must be last, got %q", lines[len(lines)-1])
	}
	if !strings.HasSuffix(lines[0], "line 990") {
		t.Fatalf("the window must start where it was asked to, got %q", lines[0])
	}
}

func TestTailTextFileDropsAHalfLine(t *testing.T) {
	path := writeLines(t, 1000)
	// A window that almost certainly starts mid-line.
	text, err := tailTextFile(path, 64, 100)
	if err != nil {
		t.Fatal(err)
	}
	if text == "" {
		t.Fatal("expected something to read")
	}
	first := strings.Split(text, "\r\n")[0]
	if !strings.HasPrefix(first, "2026-12-01") {
		t.Fatalf("the first line should be a whole one, got %q", first)
	}
}

func TestTailTextFileMissingFile(t *testing.T) {
	if _, err := tailTextFile(filepath.Join(t.TempDir(), "nope.log"), diagnosticsViewBytes, 10); !os.IsNotExist(err) {
		t.Fatalf("expected a not-exist error, got %v", err)
	}
}
