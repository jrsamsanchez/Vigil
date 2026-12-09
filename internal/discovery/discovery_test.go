// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jrsamsanchez/vigil/internal/scope"
)

func target(t *testing.T, srvURL string) (scope.Target, int) {
	t.Helper()
	host, port, err := net.SplitHostPort(srvURL)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	return scope.Target{Addr: netip.MustParseAddr(host)}, p
}

func testOptions() Options {
	return Options{Concurrency: 4, RatePerSecond: 1000, ConnectTimeout: 2 * time.Second, BannerTimeout: 2 * time.Second}
}

// Regression: Go's TLS client refuses TLS 1.0/1.1 by default, so the
// "Outdated TLS version" check could never fire. A server capped at TLS 1.1
// must be seen as TLS 1.1.
func TestGrabTLSSeesOldVersions(t *testing.T) {
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: v}
		srv.StartTLS()
		tg, port := target(t, srv.Listener.Addr().String())
		opt := testOptions()
		opt.Pace = NewPacer(opt)
		info, _, _ := grabTLS(context.Background(), tg, port, opt)
		srv.Close()
		if info == nil {
			t.Fatalf("%s: no TLS info", tls.VersionName(v))
		}
		if info.Version != tls.VersionName(v) {
			t.Fatalf("got %s, want %s", info.Version, tls.VersionName(v))
		}
	}
}

// Regression: TLS handshakes and later stages dialled outside the rate
// limiter, so --gentle undercounted. Every connection goes through the Pacer.
func TestEveryConnectionIsPaced(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	var accepted atomic.Int32
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			accepted.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	tg, port := target(t, srv.Listener.Addr().String())
	opt := testOptions()
	opt.Ports = []int{port}
	opt.Concurrency, opt.RatePerSecond = 1, 5 // like --gentle, but faster
	opt.Pace = NewPacer(opt)
	start := time.Now()
	svcs, err := Scan(context.Background(), []scope.Target{tg}, opt, nil)
	if err != nil || len(svcs) != 1 || svcs[0].TLS == nil {
		t.Fatalf("scan: %v %+v", err, svcs)
	}
	// A third connection, as an active check would make, also waits.
	c, err := opt.Pace.DialContext(context.Background(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	elapsed := time.Since(start)
	// The server notes a connection after accepting it, which can lag the dial.
	for wait := time.Now().Add(2 * time.Second); accepted.Load() < 3 && time.Now().Before(wait); {
		time.Sleep(10 * time.Millisecond)
	}
	n := accepted.Load()
	if n < 3 {
		t.Fatalf("server saw %d connections, want at least 3", n)
	}
	// n connections at 5/s with a burst of 1 take at least (n-1)/5 s.
	if min := time.Duration(n-1) * 200 * time.Millisecond * 9 / 10; elapsed < min {
		t.Fatalf("%d connections in %v: faster than the rate limit (%v)", n, elapsed, min)
	}
}
