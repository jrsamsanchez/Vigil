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

func TestJoinChecksTheToken(t *testing.T) {
	var out, errb bytes.Buffer
	if err := runJoin(context.Background(), []string{"--data", t.TempDir()}, strings.NewReader(""), &out, &errb); err == nil {
		t.Fatal("joined without a token")
	}
	err := runJoin(context.Background(), []string{"--data", t.TempDir(), "-"}, strings.NewReader("SJ1.not-vigil\n"), &out, &errb)
	if err == nil || !strings.Contains(err.Error(), "VJ1.") {
		t.Fatalf("got %v", err)
	}
	if err := runScanner(context.Background(), []string{"--data", t.TempDir()}, &errb); err == nil || !strings.Contains(err.Error(), "vigil join") {
		t.Fatalf("scanner without joining: %v", err)
	}
}

func TestLoopbackListen(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:8443": true, "localhost:8443": true, "[::1]:8443": true, ":8443": false, "0.0.0.0:8443": false, "10.0.0.2:8443": false} {
		if loopbackListen(addr) != want {
			t.Errorf("%s: want %v", addr, want)
		}
	}
}
