// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/vigil/internal/discovery"
	"github.com/jrsamsanchez/vigil/internal/model"
	"github.com/jrsamsanchez/vigil/internal/store"
)

type client struct {
	t   *testing.T
	url string
	hc  *http.Client
}

func (c *client) do(method, path string, body any, out any) int {
	c.t.Helper()
	var r *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = strings.NewReader(string(b))
	} else {
		r = strings.NewReader("")
	}
	req, _ := http.NewRequest(method, c.url+path, r)
	req.Header.Set("X-Vigil", "1")
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func newTestServer(t *testing.T) (*client, string, *Runner) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	auth, initial, err := LoadAuth(dir)
	if err != nil || initial == "" {
		t.Fatalf("auth: %v %q", err, initial)
	}
	r := &Runner{Store: st, Discovery: func(o *discovery.Options) { o.BannerTimeout = 300 * time.Millisecond }}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r.Start(ctx)
	srv := &Server{Store: st, Auth: auth, Runner: r}
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)
	hc := ts.Client()
	hc.Jar, _ = cookiejar.New(nil)
	return &client{t: t, url: ts.URL, hc: hc}, initial, r
}

func TestFirstStartAndPasswordChange(t *testing.T) {
	c, initial, _ := newTestServer(t)
	if code := c.do("GET", "/api/scans", nil, nil); code != 401 {
		t.Fatalf("signed out: %d", code)
	}
	var e map[string]string
	if code := c.do("POST", "/api/login", map[string]string{"User": AdminUser, "Password": "wrong"}, &e); code != 401 {
		t.Fatalf("wrong password: %d", code)
	}
	var me map[string]any
	if code := c.do("POST", "/api/login", map[string]string{"User": AdminUser, "Password": initial}, &me); code != 200 || me["must_change"] != true {
		t.Fatalf("login: %d %v", code, me)
	}
	if code := c.do("GET", "/api/scans", nil, &e); code != 403 || !strings.Contains(e["error"], "password") {
		t.Fatalf("before change: %d %v", code, e)
	}
	if code := c.do("POST", "/api/password", map[string]string{"Current": initial, "New": "short"}, &e); code != 400 {
		t.Fatalf("short password accepted: %d", code)
	}
	if code := c.do("POST", "/api/password", map[string]string{"Current": initial, "New": "a long new password"}, nil); code != 200 {
		t.Fatalf("change: %d", code)
	}
	if code := c.do("GET", "/api/scans", nil, nil); code != 200 {
		t.Fatalf("after change: %d", code)
	}
	if code := c.do("GET", "/api/nothing", nil, &e); code != 404 || e["error"] == "" {
		t.Fatalf("unknown route: %d %v", code, e)
	}
}

func TestRequestsFromOtherSitesRefused(t *testing.T) {
	c, initial, _ := newTestServer(t)
	c.do("POST", "/api/login", map[string]string{"User": AdminUser, "Password": initial}, nil)
	// No X-Vigil header, as a form on another site would send.
	req, _ := http.NewRequest("POST", c.url+"/api/password", strings.NewReader(`{"Current":"x","New":"yyyyyyyyyyyyyy"}`))
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("got %d", resp.StatusCode)
	}
	req, _ = http.NewRequest("POST", c.url+"/api/password", strings.NewReader(`{}`))
	req.Header.Set("X-Vigil", "1")
	req.Header.Set("Origin", "https://evil.example")
	resp, _ = c.hc.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("other origin: %d", resp.StatusCode)
	}
}

func TestLockoutAfterWrongPasswords(t *testing.T) {
	a, initial, err := LoadAuth(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		_, _ = a.SignIn(AdminUser, "nope", "192.0.2.9")
	}
	if _, err := a.SignIn(AdminUser, initial, "192.0.2.9"); err != ErrSlowDown {
		t.Fatalf("got %v, want ErrSlowDown", err)
	}
	if _, err := a.SignIn(AdminUser, initial, "192.0.2.10"); err != nil {
		t.Fatalf("another address: %v", err)
	}
	b, _ := os.ReadFile(filepath.Join(a.dir, "account.json"))
	if strings.Contains(string(b), initial) {
		t.Fatal("the password is stored in clear text")
	}
}

func fakeRedis(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if strings.HasPrefix(line, "INFO") {
						body := "redis_version:6.0.5\r\n"
						fmt.Fprintf(c, "$%d\r\n%s\r\n", len(body), body)
					} else if strings.TrimSpace(line) != "" {
						fmt.Fprint(c, "-ERR unknown command\r\n")
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestScanThroughAPI(t *testing.T) {
	c, initial, r := newTestServer(t)
	c.do("POST", "/api/login", map[string]string{"User": AdminUser, "Password": initial}, nil)
	c.do("POST", "/api/password", map[string]string{"Current": initial, "New": "a long new password"}, nil)
	var e map[string]string
	if code := c.do("POST", "/api/scans", map[string]any{"targets": []string{"127.0.0.1"}}, &e); code != 400 || !strings.Contains(e["error"], "scope") {
		t.Fatalf("scan without scope: %d %v", code, e)
	}
	if code := c.do("PUT", "/api/scope", map[string]any{"networks": []string{"127.0.0.1"}}, &e); code != 400 {
		t.Fatalf("scope without authorization: %d", code)
	}
	// Regression: a scope of host names alone scanned whatever DNS returned.
	if code := c.do("PUT", "/api/scope", map[string]any{"domains": []string{"example.com"}, "authorized": true}, &e); code != 400 || !strings.Contains(e["error"], "networks") {
		t.Fatalf("domain-only scope accepted: %d %v", code, e)
	}
	if code := c.do("PUT", "/api/scope", map[string]any{"networks": []string{"127.0.0.1"}, "exclude": []string{"127.0.0.2"}, "authorized": true}, nil); code != 400 {
		t.Fatalf("scope with an unknown field accepted: %d", code)
	}
	if code := c.do("PUT", "/api/scope", map[string]any{"networks": []string{"127.0.0.1"}, "authorized": true}, nil); code != 200 {
		t.Fatalf("scope: %d", code)
	}
	if code := c.do("POST", "/api/scans", map[string]any{"targets": []string{"192.0.2.1"}}, &e); code != 400 {
		t.Fatalf("out of scope accepted: %d", code)
	}
	port := fakeRedis(t)
	called := false
	r.Credentialed = func(ctx context.Context, ids []string, res *model.ScanResult) []string {
		called = len(ids) == 1 && ids[0] == "login1"
		return []string{"test warning"}
	}
	var sc store.Scan
	if code := c.do("POST", "/api/scans", map[string]any{"targets": []string{"127.0.0.1"}, "ports": strconv.Itoa(port), "credentials": []string{"login1"}}, &sc); code != 200 {
		t.Fatalf("start: %d", code)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		var got struct{ Scan store.Scan }
		c.do("GET", "/api/scans/"+sc.ID, nil, &got)
		if got.Scan.Status == store.ScanDone {
			if got.Scan.Findings != 1 || !strings.Contains(got.Scan.Error, "test warning") {
				t.Fatalf("scan: %+v", got.Scan)
			}
			break
		}
		if got.Scan.Status == store.ScanFailed || time.Now().After(deadline) {
			t.Fatalf("scan did not finish: %+v", got.Scan)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !called {
		t.Fatal("the credentialed step was not called with the login")
	}
	var fs []store.Tracked
	c.do("GET", "/api/findings", nil, &fs)
	if len(fs) != 1 || fs[0].Title != "Redis server without a password" {
		t.Fatalf("findings: %+v", fs)
	}
	if code := c.do("POST", "/api/findings/state", map[string]string{"ID": fs[0].ID, "State": "false_positive", "Note": "test box"}, nil); code != 200 {
		t.Fatalf("state: %d", code)
	}
	c.do("GET", "/api/findings?state=false_positive", nil, &fs)
	if len(fs) != 1 || fs[0].ChangedBy != AdminUser {
		t.Fatalf("after state change: %+v", fs)
	}
}

func TestMain(m *testing.M) {
	pbkdf2Iterations = 1000 // fast tests; the stored count is used to check
	os.Exit(m.Run())
}
