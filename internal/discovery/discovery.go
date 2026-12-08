// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package discovery finds open TCP ports and grabs service banners using
// plain connect() scans. It needs no root privileges and is rate limited so
// scans don't degrade the systems being assessed.
package discovery

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/jrsamsanchez/vigil/internal/model"
	"github.com/jrsamsanchez/vigil/internal/scope"
)

// Options tunes a scan.
type Options struct {
	Ports          []int
	Concurrency    int           // parallel connection attempts
	RatePerSecond  float64       // max new connections per second across the scan
	ConnectTimeout time.Duration // per connection attempt
	BannerTimeout  time.Duration // per banner read
	// Pace, if set, is shared with later stages (active checks) so that
	// every connection of a scan counts against one rate limit.
	Pace *Pacer
}

// Pacer opens every connection a scan makes, at no more than the scan's
// rate: port probes, TLS handshakes and active checks alike.
type Pacer struct {
	lim     *rate.Limiter
	timeout time.Duration
}

// NewPacer returns a Pacer for opt's rate and connect timeout.
func NewPacer(opt Options) *Pacer {
	r := opt.RatePerSecond
	if r <= 0 {
		r = 100
	}
	burst := int(r)/10 + 1
	if opt.Concurrency == 1 {
		burst = 1
	}
	t := opt.ConnectTimeout
	if t <= 0 {
		t = 1500 * time.Millisecond
	}
	return &Pacer{lim: rate.NewLimiter(rate.Limit(r), burst), timeout: t}
}

// DialContext waits for the rate limit, then connects.
func (p *Pacer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := p.lim.Wait(ctx); err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: p.timeout}
	return d.DialContext(ctx, network, addr)
}

// DefaultOptions are safe for production networks.
func DefaultOptions() Options {
	return Options{
		Ports:          TopPorts,
		Concurrency:    256,
		RatePerSecond:  500,
		ConnectTimeout: 1500 * time.Millisecond,
		BannerTimeout:  2 * time.Second,
	}
}

// Scan probes every target/port pair and returns the open services with banners.
// Progress, if non-nil, is called after each probe with (done, total).
func Scan(ctx context.Context, targets []scope.Target, opt Options, progress func(done, total int)) ([]model.Service, error) {
	if opt.Concurrency <= 0 {
		opt.Concurrency = 1
	}
	if opt.Pace == nil {
		opt.Pace = NewPacer(opt)
	}

	type job struct {
		t    scope.Target
		port int
	}
	jobs := make(chan job)
	var (
		mu       sync.Mutex
		services []model.Service
		done     int
		total    = len(targets) * len(opt.Ports)
		wg       sync.WaitGroup
	)
	for i := 0; i < opt.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					continue // context cancelled; drain
				}
				svc, open := probe(ctx, j.t, j.port, opt)
				mu.Lock()
				if open {
					services = append(services, svc)
				}
				done++
				if progress != nil {
					progress(done, total)
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, t := range targets {
		for _, p := range opt.Ports {
			select {
			case jobs <- job{t, p}:
			case <-ctx.Done():
				break feed
			}
		}
	}
	close(jobs)
	wg.Wait()
	return services, ctx.Err()
}

func hostLabel(t scope.Target) string {
	if t.Name != "" {
		return t.Name
	}
	return t.Addr.String()
}

func probe(ctx context.Context, t scope.Target, port int, opt Options) (model.Service, bool) {
	addr := netip.AddrPortFrom(t.Addr, uint16(port)).String()
	conn, err := opt.Pace.DialContext(ctx, "tcp", addr)
	if err != nil {
		return model.Service{}, false
	}
	svc := model.Service{Host: hostLabel(t), IP: t.Addr.String(), Port: port, Protocol: "tcp"}

	if likelyTLS(port) {
		conn.Close()
		svc.TLS, svc.Banner = grabTLS(ctx, t, port, opt)
		return svc, true
	}
	svc.Banner = grabBanner(conn, t, port, opt.BannerTimeout)
	conn.Close()
	// Some services (HTTPS on non-standard ports) only reveal themselves to a TLS client.
	if svc.Banner == "" || speaksTLS(svc.Banner) {
		if info, b := grabTLS(ctx, t, port, opt); info != nil {
			svc.TLS, svc.Banner = info, b
		}
	}
	return svc, true
}

// grabBanner waits for a greeting (SSH, FTP, SMTP...) and, if the server
// stays silent, sends a minimal HTTP request.
func grabBanner(conn net.Conn, t scope.Target, port int, timeout time.Duration) string {
	buf := make([]byte, 2048)
	_ = conn.SetReadDeadline(time.Now().Add(timeout / 2))
	n, _ := conn.Read(buf)
	if n > 0 {
		return clean(buf[:n])
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: vigil-scanner\r\n\r\n", hostHeader(t, port))
	n, _ = io.ReadFull(conn, buf)
	return clean(buf[:n])
}

func grabTLS(ctx context.Context, t scope.Target, port int, opt Options) (*model.TLSInfo, string) {
	addr := netip.AddrPortFrom(t.Addr, uint16(port)).String()
	raw, err := opt.Pace.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, ""
	}
	tc := tls.Client(raw, inspectConfig(t.Name))
	defer tc.Close()
	hctx, cancel := context.WithTimeout(ctx, opt.BannerTimeout+opt.ConnectTimeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		return nil, ""
	}
	st := tc.ConnectionState()
	info := &model.TLSInfo{Version: tls.VersionName(st.Version)}
	if len(st.PeerCertificates) > 0 {
		cert := st.PeerCertificates[0]
		info.Subject = cert.Subject.String()
		info.Issuer = cert.Issuer.String()
		info.NotAfter = cert.NotAfter
		info.DNSNames = cert.DNSNames
	}
	_ = tc.SetDeadline(time.Now().Add(opt.BannerTimeout))
	fmt.Fprintf(tc, "HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: vigil-scanner\r\n\r\n", hostHeader(t, port))
	r := bufio.NewReader(tc)
	buf := make([]byte, 2048)
	n, _ := io.ReadFull(r, buf)
	return info, clean(buf[:n])
}

// inspectConfig is the client configuration used to look at a server's TLS
// setup. It offers TLS 1.0 to 1.3 and every cipher suite Go implements,
// including the insecure ones, so that old servers still complete a
// handshake and can be reported as outdated. We are inspecting the
// certificate, not trusting it, and nothing secret is sent.
func inspectConfig(name string) *tls.Config {
	var suites []uint16
	for _, c := range tls.CipherSuites() {
		suites = append(suites, c.ID)
	}
	for _, c := range tls.InsecureCipherSuites() {
		suites = append(suites, c.ID)
	}
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // inspection only
		ServerName:         name,
		MinVersion:         tls.VersionTLS10, //nolint:gosec // to detect old servers
		CipherSuites:       suites,
	}
}

func hostHeader(t scope.Target, port int) string {
	h := t.Addr.String()
	if t.Name != "" {
		h = t.Name
	} else if t.Addr.Is6() {
		h = "[" + h + "]"
	}
	return h + ":" + strconv.Itoa(port)
}

// speaksTLS reports a plain-HTTP answer that says the port wants TLS
// (Go, nginx and Apache wording).
func speaksTLS(banner string) bool {
	b := strings.ToLower(banner)
	return strings.Contains(b, "http request to an https server") ||
		strings.Contains(b, "plain http request was sent to https port") ||
		strings.Contains(b, "speaking plain http to an ssl-enabled server")
}

func likelyTLS(port int) bool {
	switch port {
	case 443, 465, 636, 853, 989, 990, 992, 993, 995, 5986, 6443, 8443, 9443:
		return true
	}
	return false
}

func clean(b []byte) string {
	s := strings.ToValidUTF8(string(b), "")
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || (r >= 0x20 && r != 0x7f) {
			return r
		}
		return -1
	}, s)
	return strings.TrimSpace(s)
}
