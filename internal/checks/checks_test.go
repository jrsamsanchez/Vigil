// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"context"
	"testing"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
)

func titles(fs []model.Finding) map[string]model.Finding {
	m := map[string]model.Finding{}
	for _, f := range fs {
		m[f.Title] = f
	}
	return m
}

func TestPassiveChecks(t *testing.T) {
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	svcs := []model.Service{
		{Host: "a", Port: 23},
		{Host: "b", Port: 21, Banner: "220 (vsFTPd 3.0.3)"},
		{Host: "c", Port: 443, TLS: &model.TLSInfo{Version: "TLS 1.0", Subject: "CN=c", NotAfter: now.Add(-time.Hour)}},
		{Host: "d", Port: 8443, TLS: &model.TLSInfo{Version: "TLS 1.3", Subject: "CN=d", NotAfter: now.Add(10 * 24 * time.Hour)}},
		{Host: "e", Port: 2375, Banner: "HTTP/1.1 404 Not Found\r\nApi-Version: 1.43\r\nServer: Docker/24.0.7 (linux)"},
		{Host: "f", Port: 443, TLS: &model.TLSInfo{Version: "TLS 1.3", Subject: "CN=f", NotAfter: now.Add(365 * 24 * time.Hour)}},
	}
	got := titles(Run(context.Background(), svcs, true, Env{Now: now}))
	for title, host := range map[string]string{
		"Telnet service exposed":                 "a",
		"FTP without TLS":                        "b",
		"TLS certificate expired":                "c",
		"Outdated TLS version":                   "c",
		"TLS certificate expires within 30 days": "d",
		"Docker Engine API without TLS":          "e",
	} {
		f, ok := got[title]
		if !ok || f.Host != host {
			t.Errorf("%s: got %+v", title, f)
		}
	}
	if len(got) != 6 {
		t.Errorf("got %d findings, want 6 (host f is healthy): %v", len(got), got)
	}
}

func TestPassiveOnlySkipsActiveChecks(t *testing.T) {
	called := false
	env := Env{Dial: nil}
	svcs := []model.Service{{Host: "r", IP: "192.0.2.1", Port: 6379, Banner: "-ERR"}}
	env.Timeout = time.Millisecond
	fs := Run(context.Background(), svcs, true, env)
	if called || len(fs) != 0 {
		t.Fatalf("an active check ran in passive mode: %+v", fs)
	}
}
