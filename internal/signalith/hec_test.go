// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package signalith

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// Regression: a prefix check let http://localhost.evil.example (and
// http://127.0.0.1.evil.example) receive the token in clear text.
func TestCheckURL(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://signalith.example:9000":     true,
		"HTTPS://signalith.example":          true,
		"http://localhost:8088":              true,
		"http://LOCALHOST":                   true,
		"http://127.0.0.1:8088":              true,
		"http://127.8.9.10":                  true,
		"http://[::1]:8088":                  true,
		"http://localhost.evil.example":      false,
		"http://localhost.evil.example:8088": false,
		"http://127.0.0.1.evil.example":      false,
		"http://localhost@evil.example":      false,
		"http://user:pw@localhost":           false,
		"http://signalith.example":           false,
		"http://10.0.0.5":                    false,
		"ftp://localhost":                    false,
		"localhost:8088":                     false,
		"":                                   false,
	} {
		if err := CheckURL(u); (err == nil) != ok {
			t.Errorf("CheckURL(%q) = %v, want ok=%v", u, err, ok)
		}
	}
}

// Regression: a redirect could carry the token to another host.
func TestSendRefusesRedirects(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/services/collector/event", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	s := &Sender{URL: srv.URL, Token: "secret", HTTP: &http.Client{Timeout: 5 * time.Second}}
	err := s.Send(context.Background(), []Event{{Event: map[string]any{"a": 1}}})
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("err = %v, want a redirect refusal", err)
	}
	if leaked.Load() {
		t.Fatal("the token reached the redirect target")
	}
}

// Regression: banners and versions from hosts reached Signalith events
// with escape sequences intact.
func TestEventsStripControlCharacters(t *testing.T) {
	r := &model.ScanResult{
		Services: []model.Service{{Host: "h", Port: 6379, Protocol: "tcp", Product: "Redis", Version: "7.2\x1b[2J"}},
		Findings: []model.Finding{{Host: "h", Port: 6379, Title: "x\r\nforged: line", Evidence: "\x1b]0;t\x07"}},
	}
	for _, e := range Events(r, "scanner", "", "") {
		for k, v := range e.Event {
			if s, ok := v.(string); ok && strings.ContainsAny(s, "\x1b\r\n\x07") {
				t.Errorf("%s = %q keeps a control character", k, s)
			}
		}
	}
}
