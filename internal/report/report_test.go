// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// Regression: text a scanned host sent (a Redis version, a banner) could
// carry terminal escape sequences into the text report.
func TestTextStripsControlCharacters(t *testing.T) {
	r := &model.ScanResult{
		Services: []model.Service{{Host: "h", Port: 6379, Protocol: "tcp", Product: "Redis", Version: "7.2\x1b]0;owned\x07"}},
		Findings: []model.Finding{{Host: "h", Port: 6379, Title: "t\x1b[2J\nRISK fake row", Severity: model.SevHigh}},
	}
	var b bytes.Buffer
	if err := Text(&b, r); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(b.String(), "\x1b\x07") {
		t.Fatalf("escape sequence in report: %q", b.String())
	}
	if strings.Contains(b.String(), "\nRISK fake row") {
		t.Fatal("a finding title started a new line")
	}
}
