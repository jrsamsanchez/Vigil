// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"

	"context"
	"github.com/jrsamsanchez/vigil/internal/discovery"
	"strings"
	"testing"
)

func TestParsePorts(t *testing.T) {
	got, err := discovery.ParsePorts("22, 80,8000-8002,80")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 || got[0] != 22 || got[4] != 8002 {
		t.Fatalf("got %v", got)
	}
	for _, bad := range []string{"0", "70000", "90-80", "ssh"} {
		if _, err := discovery.ParsePorts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestScanNeedsScope(t *testing.T) {
	var out, errb bytes.Buffer
	err := runScan(context.Background(), []string{"127.0.0.1"}, &out, &errb)
	if err == nil || !strings.Contains(err.Error(), "--scope is required") {
		t.Fatalf("got %v", err)
	}
}
