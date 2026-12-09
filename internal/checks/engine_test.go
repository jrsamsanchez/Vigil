// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
)

func svcFor(t *testing.T, addr string, banner string) model.Service {
	t.Helper()
	host, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	return model.Service{Host: host, IP: host, Port: p, Protocol: "tcp", Banner: banner}
}

func byCheck(fs []model.Finding) map[string]model.Finding {
	m := map[string]model.Finding{}
	for _, f := range fs {
		parts := strings.Split(f.ID, ":")
		m[parts[len(parts)-1]] = f
	}
	return m
}

func TestBuiltinCheckIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range All() {
		if seen[c.ID] {
			t.Errorf("duplicate check %s", c.ID)
		}
		seen[c.ID] = true
	}
	if len(seen) < 75 {
		t.Errorf("only %d checks", len(seen))
	}
}

func TestYAMLWebChecks(t *testing.T) {
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		switch r.URL.Path {
		case "/.git/HEAD":
			_, _ = io.WriteString(w, "ref: refs/heads/main\n")
		case "/.env":
			_, _ = io.WriteString(w, "APP_NAME=x\nDB_PASSWORD=hunter2\n")
		case "/":
			if r.Header.Get("Origin") != "" {
				w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := svcFor(t, srv.Listener.Addr().String(), "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\n\r\n")
	got := byCheck(Run(context.Background(), []model.Service{s}, false, Env{Timeout: 2 * time.Second}))
	for _, id := range []string{"vigil-http-git-exposed", "vigil-http-env-exposed", "vigil-http-cors-any-origin-credentials", "vigil-http-basic-cleartext"} {
		if _, ok := got[id]; !ok {
			t.Errorf("missing %s (got %v)", id, keys(got))
		}
	}
	for _, id := range []string{"vigil-http-svn-exposed", "vigil-http-apache-status", "vigil-http-phpinfo"} {
		if _, ok := got[id]; ok {
			t.Errorf("false positive %s", id)
		}
	}
	if f := got["vigil-http-env-exposed"]; strings.Contains(f.Evidence, "hunter2") {
		t.Errorf("evidence copied a secret: %q", f.Evidence)
	}
	for _, m := range methods {
		if m != "GET" && m != "HEAD" && m != "OPTIONS" && m != "TRACE" { // TRACE: vigil-http-trace
			t.Errorf("sent %s", m)
		}
	}
	// Passive scans send nothing beyond discovery.
	n := len(methods)
	got = byCheck(Run(context.Background(), []model.Service{s}, true, Env{Timeout: 2 * time.Second}))
	if len(methods) != n {
		t.Errorf("passive run sent %d requests", len(methods)-n)
	}
	if _, ok := got["vigil-http-basic-cleartext"]; !ok {
		t.Error("passive rule did not run in a passive scan")
	}
}

func keys(m map[string]model.Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestYAMLRulesAreValidated(t *testing.T) {
	bad := map[string]string{
		"post":          "- {id: x-post, title: T, severity: low, remediation: R, request: {method: POST, path: /}}",
		"delete":        "- {id: x-del, title: T, severity: low, remediation: R, request: {method: DELETE, path: /}}",
		"no slash":      "- {id: x-path, title: T, severity: low, remediation: R, request: {path: x}}",
		"host header":   "- {id: x-host, title: T, severity: low, remediation: R, request: {path: /, headers: {Host: evil}}}",
		"severity":      "- {id: x-sev, title: T, severity: urgent, remediation: R}",
		"no remedy":     "- {id: x-rem, title: T, severity: low}",
		"bad id":        "- {id: X Y, title: T, severity: low, remediation: R}",
		"status w/o rq": "- {id: x-st, title: T, severity: low, remediation: R, match: {status: [200]}}",
		"unknown key":   "- {id: x-uk, title: T, severity: low, remediation: R, bogus: 1}",
		"both":          "- {id: x-both, title: T, severity: low, remediation: R, request: {path: /, send: x}}",
	}
	for name, y := range bad {
		if _, err := ParseRules([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadUserChecks(t *testing.T) {
	dir := t.TempDir()
	rule := "- id: acme-banner\n  title: Acme debug banner\n  severity: low\n  when: {banner: 'ACME-DEBUG'}\n  remediation: Turn debug off.\n"
	if err := os.WriteFile(filepath.Join(dir, "acme.yaml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	rulesMu.RLock()
	saved := ruleList
	rulesMu.RUnlock()
	t.Cleanup(func() { rulesMu.Lock(); ruleList = saved; rulesMu.Unlock() })
	if n, err := Load(dir); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("loaded the same ID twice")
	}
	got := byCheck(Run(context.Background(), []model.Service{{Host: "h", Port: 7, Banner: "ACME-DEBUG on"}}, true, Env{}))
	if _, ok := got["acme-banner"]; !ok {
		t.Fatal("user check did not run")
	}
}

// fakeSSH serves an identification line and one KEXINIT.
func fakeSSH(t *testing.T, kex, ciphers, macs string) string {
	t.Helper()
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
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_8.0\r\n")
				p := append([]byte{20}, make([]byte, 16)...)
				for _, l := range []string{kex, "ssh-ed25519,ssh-dss", ciphers, ciphers, macs, macs, "none", "none", "", ""} {
					p = binary.BigEndian.AppendUint32(p, uint32(len(l)))
					p = append(p, l...)
				}
				p = append(p, 0, 0, 0, 0, 0)
				pad := 8 - (len(p)+5)%8
				if pad < 4 {
					pad += 8
				}
				pkt := binary.BigEndian.AppendUint32(nil, uint32(len(p)+pad+1))
				pkt = append(pkt, byte(pad))
				pkt = append(pkt, p...)
				pkt = append(pkt, make([]byte, pad)...)
				_, _ = c.Write(pkt)
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestSSHChecks(t *testing.T) {
	addr := fakeSSH(t, "curve25519-sha256,diffie-hellman-group1-sha1", "chacha20-poly1305@openssh.com,aes128-cbc", "hmac-sha2-256-etm@openssh.com,hmac-md5")
	s := svcFor(t, addr, "SSH-2.0-OpenSSH_8.0")
	got := byCheck(Run(context.Background(), []model.Service{s}, false, Env{Timeout: 2 * time.Second}))
	for _, id := range []string{"vigil-ssh-weak-kex", "vigil-ssh-weak-cipher", "vigil-ssh-weak-mac", "vigil-ssh-weak-hostkey", "vigil-ssh-terrapin"} {
		if _, ok := got[id]; !ok {
			t.Errorf("missing %s", id)
		}
	}
	if got["vigil-ssh-terrapin"].CVE != "CVE-2023-48795" {
		t.Error("Terrapin without its CVE")
	}

	strict := fakeSSH(t, "curve25519-sha256,kex-strict-s-v00@openssh.com", "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com")
	got = byCheck(Run(context.Background(), []model.Service{svcFor(t, strict, "SSH-2.0-OpenSSH_9.6")}, false, Env{Timeout: 2 * time.Second}))
	for _, id := range []string{"vigil-ssh-weak-kex", "vigil-ssh-weak-cipher", "vigil-ssh-weak-mac", "vigil-ssh-terrapin"} {
		if _, ok := got[id]; ok {
			t.Errorf("false positive %s", id)
		}
	}
}

func TestTLSWeakCipherAndOldVersions(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, //nolint:gosec // the weak server under test
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}}
	srv.StartTLS()
	defer srv.Close()
	s := svcFor(t, srv.Listener.Addr().String(), "HTTP/1.1 200 OK\r\n\r\n")
	s.TLS = &model.TLSInfo{Version: "TLS 1.2", Subject: "CN=x", NotAfter: time.Now().Add(time.Hour * 24 * 365)}
	got := byCheck(Run(context.Background(), []model.Service{s}, false, Env{Timeout: 2 * time.Second}))
	if f, ok := got["vigil-tls-weak-cipher"]; !ok || f.CVE != "CVE-2016-2183" {
		t.Errorf("3DES not found: %+v", f)
	}
	if f, ok := got["vigil-tls-old-accepted"]; !ok || !strings.Contains(f.Evidence, "TLS 1.0") {
		t.Errorf("TLS 1.0 not found: %+v", f)
	}
}

func TestVNCNoAuth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "RFB 003.008\n")
		buf := make([]byte, 12)
		_, _ = io.ReadFull(c, buf)
		_, _ = c.Write([]byte{2, 1, 2}) // None and VNC authentication
		_, _ = io.Copy(io.Discard, c)
	}()
	s := svcFor(t, ln.Addr().String(), "RFB 003.008")
	got := byCheck(Run(context.Background(), []model.Service{s}, false, Env{Timeout: 2 * time.Second}))
	if f, ok := got["vigil-vnc-no-auth"]; !ok || f.Severity != model.SevCritical {
		t.Fatalf("got %v", keys(got))
	}
}

func TestFactChecks(t *testing.T) {
	pub := func(port int, proto string, facts map[string]string) model.Service {
		return model.Service{Host: "203.0.113.5", IP: "203.0.113.5", Port: port, Protocol: proto, Facts: facts}
	}
	svcs := []model.Service{
		pub(445, "tcp", map[string]string{"smb.signing": "not-required", "smb.dialect": "3.0.2"}),
		pub(3389, "tcp", map[string]string{"rdp.nla": "not-required"}),
		pub(53, "udp", map[string]string{"dns.recursion": "available"}),
		pub(623, "udp", map[string]string{"ipmi.version": "2.0", "ipmi.anonymous": "enabled"}),
		pub(161, "udp", map[string]string{"snmp.community": "public"}),
		{Host: "10.0.0.5", IP: "10.0.0.5", Port: 53, Protocol: "udp", Facts: map[string]string{"dns.recursion": "available"}},
	}
	fs := Run(context.Background(), svcs, true, Env{})
	ids := map[string]model.Finding{}
	for _, f := range fs {
		ids[f.ID] = f
	}
	for _, id := range []string{"203.0.113.5:445:vigil-smb-signing", "203.0.113.5:3389:vigil-rdp-no-nla", "203.0.113.5:53:vigil-dns-open-resolver",
		"203.0.113.5:623:vigil-ipmi-v2-rakp", "203.0.113.5:623:vigil-ipmi-anonymous", "203.0.113.5:161:vigil-snmp-community"} {
		if _, ok := ids[id]; !ok {
			t.Errorf("missing %s", id)
		}
	}
	if _, ok := ids["10.0.0.5:53:vigil-dns-open-resolver"]; ok {
		t.Error("an internal resolver offering recursion was reported")
	}
	if f := ids["203.0.113.5:53:vigil-dns-open-resolver"]; f.Protocol != "udp" {
		t.Error("UDP finding without protocol")
	}
	if f := ids["203.0.113.5:623:vigil-ipmi-v2-rakp"]; f.CVE != "CVE-2013-4786" {
		t.Error("RAKP finding without its CVE")
	}
}

func TestEndOfLife(t *testing.T) {
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		product, version string
		eol              bool
	}{
		{"PHP", "7.4.33", true},
		{"PHP", "8.3.1", false},
		{"PHP", "8.10.0", false}, // not the 8.1 series
		{"OpenSSL", "1.0.2k", true},
		{"OpenSSL", "3.0.13", true},
		{"OpenSSL", "3.5.0", false},
		{"Microsoft Exchange Server", "15.2.1544.4", true},
		{"Microsoft Exchange Server", "15.2.2562.17", false}, // Subscription Edition
		{"Microsoft SQL Server", "13.0.5026", true},
		{"Microsoft SQL Server", "16.0.1000", false},
		{"Apache HTTP Server", "2.4.62", false},
		{"Apache HTTP Server", "2.2.34", true},
		{"PHP", "", false},
	}
	for _, c := range cases {
		_, _, _, ok := EndOfLife(c.product, c.version, now)
		if ok != c.eol {
			t.Errorf("%s %s: end of life %v", c.product, c.version, ok)
		}
	}
	// Before the date, a series is still supported.
	if _, _, _, ok := EndOfLife("PHP", "8.2.10", now); ok {
		t.Error("PHP 8.2 reported before 2026-12-31")
	}
	s := model.Service{Host: "h", Port: 80, Product: "Apache HTTP Server", Version: "2.4.29",
		Components: []model.Component{{Product: "PHP", Version: "7.2.24"}, {Product: "OpenSSL", Version: "1.1.1"}}}
	got := map[string]bool{}
	for _, f := range Run(context.Background(), []model.Service{s}, true, Env{Now: now}) {
		got[f.ID] = true
	}
	if !got["h:80:vigil-eol-php"] || !got["h:80:vigil-eol-openssl"] {
		t.Errorf("got %v", got)
	}
}

func TestOSEndOfLife(t *testing.T) {
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		os, build string
		eol       bool
	}{
		{"Ubuntu 18.04", "", true},
		{"Ubuntu 22.04", "", false},
		{"Debian 11", "", true},
		{"Debian 12", "", false},
		{"Windows Server 2012 R2", "", true},
		{"Windows Server 2016 or later", "", false},
		{"Windows 7 or Server 2008 R2", "6.1.7601", true},
		{"Windows 10 1809 or Server 2019", "10.0.17763", false},
		{"Windows 10", "10.0.19045", true},
		{"Windows Server 2022", "10.0.20348", false},
	} {
		if _, ok := OSEndOfLife(c.os, c.build, now); ok != c.eol {
			t.Errorf("%s %s: %v", c.os, c.build, ok)
		}
	}
}

func FuzzParseKEXINIT(f *testing.F) {
	f.Add([]byte{20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 'a'})
	f.Fuzz(func(t *testing.T, b []byte) { parseKEXINIT(b) })
}

func FuzzParseRules(f *testing.F) {
	f.Add([]byte("- {id: abc, title: T, severity: low, remediation: R, when: {banner: x}}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		cs, err := ParseRules(b)
		if err != nil {
			return
		}
		for _, c := range cs {
			c.Run(context.Background(), &model.Service{Banner: string(b)}, Env{Dial: func(context.Context, string, string) (net.Conn, error) {
				return nil, net.ErrClosed
			}, Timeout: time.Millisecond})
		}
	})
}
