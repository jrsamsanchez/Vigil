// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"context"
	"net"
	"strconv"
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

// Regression: the Docker Critical fired on any Api-Version header (or a
// "server: docker/" substring anywhere in a page). Both real headers are needed.
func TestDockerNeedsBothHeaders(t *testing.T) {
	for banner, want := range map[string]bool{
		"HTTP/1.1 404 Not Found\r\nApi-Version: 1.43\r\nServer: Docker/24.0.7 (linux)":      true,
		"HTTP/1.1 200 OK\r\nserver: Docker/27.1.1 (linux)\r\napi-version: 1.46\r\n\r\nbody": true,
		"HTTP/1.1 200 OK\r\nApi-Version: 2.1\r\nServer: nginx":                              false,
		"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\nServer: Docker/24.0\r\nApi-Version: 1.43":  false, // in the body
		"HTTP/1.1 200 OK\r\nX-Note: server: docker/1 api-version: 1.4":                      false,
		"HTTP/1.1 200 OK\r\nServer: Docker/24.0.7 (linux)":                                  false,
		"SSH-2.0-OpenSSH_9.6\r\nServer: Docker/24.0.7\r\nApi-Version: 1.43":                 false,
	} {
		fs := dockerAPI(context.Background(), &model.Service{Port: 2375, Banner: banner}, Env{})
		if (len(fs) > 0) != want {
			t.Errorf("%q: finding=%v, want %v", banner, len(fs) > 0, want)
		}
	}
}

// Regression: Redis's self-reported version went unchecked into the
// service, the report and Signalith events, escape sequences included.
func TestRedisVersionIsSanitized(t *testing.T) {
	for reported, want := range map[string]string{
		"7.2.4":                     "7.2.4",
		"7.2.4\x1b]0;owned\x07":     "",
		"<script>alert(1)</script>": "",
	} {
		body := "# Server\r\nredis_version:" + reported + "\r\nredis_mode:standalone\r\n"
		reply := "$" + strconv.Itoa(len(body)) + "\r\n" + body + "\r\n"
		env := Env{Timeout: time.Second, Dial: func(context.Context, string, string) (net.Conn, error) {
			c, srv := net.Pipe()
			go func() {
				defer srv.Close()
				buf := make([]byte, 64)
				_, _ = srv.Read(buf)
				_, _ = srv.Write([]byte(reply))
			}()
			return c, nil
		}}
		s := &model.Service{Host: "r", IP: "192.0.2.1", Port: 6379}
		if fs := redisNoAuth(context.Background(), s, env); len(fs) != 1 {
			t.Fatalf("%q: no finding", reported)
		}
		if s.Version != want {
			t.Errorf("%q: version %q, want %q", reported, s.Version, want)
		}
		if want == "" && (s.Product != "" || s.CPE != "") {
			t.Errorf("%q: product %q cpe %q set from a bad version", reported, s.Product, s.CPE)
		}
	}
}
