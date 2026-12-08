// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jrsamsanchez/vigil/internal/model"
)

func TestBuiltinRulesLoad(t *testing.T) {
	if n := len(Rules()); n < 200 {
		t.Fatalf("only %d built-in fingerprint rules", n)
	}
}

func TestIdentifyComponentsAndWebApps(t *testing.T) {
	cases := []struct {
		name       string
		svc        model.Service
		product    string
		version    string
		components []string // product@version
		os         string
	}{
		{"apache with openssl and php",
			model.Service{Banner: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.29 (Ubuntu) OpenSSL/1.1.1 PHP/7.2.24\r\n\r\n"},
			"Apache HTTP Server", "2.4.29", []string{"OpenSSL@1.1.1", "PHP@7.2.24"}, "Ubuntu"},
		{"php only in x-powered-by is a component of nginx",
			model.Service{Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nX-Powered-By: PHP/8.1.2\r\n\r\n"},
			"nginx", "1.24.0", []string{"PHP@8.1.2"}, ""},
		{"jenkins header",
			model.Service{Banner: "HTTP/1.1 403 Forbidden\r\nServer: Jetty(10.0.13)\r\nX-Jenkins: 2.401.3\r\n\r\n"},
			"Jetty", "10.0.13", []string{"Jenkins@2.401.3"}, ""},
		{"wordpress generator in the page",
			model.Service{Banner: "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n", Body: `<html><head><meta name="generator" content="WordPress 6.2.2" />`},
			"nginx", "", []string{"WordPress@6.2.2"}, ""},
		{"elasticsearch root document",
			model.Service{Banner: "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n", Body: `{"name":"n1","version":{"number":"7.10.2","build_flavor":"default"},"tagline":"You Know, for Search"}`},
			"Elasticsearch", "7.10.2", nil, ""},
		{"confluence version meta",
			model.Service{Banner: "HTTP/1.1 200 OK\r\n\r\n", Body: `<title>Log In - Confluence</title><meta name="ajs-version-number" content="7.13.6">`},
			"Atlassian Confluence", "7.13.6", []string{"Atlassian Confluence Data Center@7.13.6"}, ""},
		{"exchange owa path",
			model.Service{Banner: "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\nX-OWA-Version: 15.1.2507.39\r\n\r\n"},
			"Microsoft IIS", "10.0", []string{"Microsoft Exchange Server@15.1.2507.39"}, "Windows Server 2016 or later"},
		{"sql server prelogin", model.Service{Port: 1433, Banner: "MSSQL prelogin version=13.0.5026 encryption=off"},
			"Microsoft SQL Server", "13.0.5026", nil, "Windows"},
		{"activemq openwire", model.Service{Port: 61616, Banner: "ActiveMQ\x09 CacheEnabled ProviderName ActiveMQ ProviderVersion\x09 5.15.15 PlatformDetails"},
			"Apache ActiveMQ", "5.15.15", nil, ""},
		{"bind over udp", model.Service{Port: 53, Protocol: "udp", Banner: "DNS version.bind: 9.16.1-Ubuntu"},
			"ISC BIND", "9.16.1", nil, ""},
		{"dnsmasq over udp", model.Service{Port: 53, Protocol: "udp", Banner: "DNS version.bind: dnsmasq-2.80"},
			"dnsmasq", "2.80", nil, ""},
		{"ntpd", model.Service{Port: 123, Banner: `NTP version="ntpd 4.2.8p15@1.3728-o Wed Feb 16 17:13:02 UTC 2022 (1)"`},
			"NTP (ntpd)", "4.2.8p15", nil, ""},
		{"libupnp", model.Service{Port: 1900, Banner: "SSDP SERVER: Linux/2.6 UPnP/1.0 Portable SDK for UPnP devices/1.6.6"},
			"libupnp", "1.6.6", nil, ""},
		{"rabbitmq amqp", model.Service{Port: 5672, Banner: "AMQP product=RabbitMQ version=3.8.9"},
			"RabbitMQ", "3.8.9", []string{"RabbitMQ (Pivotal)@3.8.9"}, ""},
		{"libssh", model.Service{Banner: "SSH-2.0-libssh_0.8.1"}, "libssh", "0.8.1", nil, ""},
	}
	for _, c := range cases {
		s := c.svc
		Identify(&s)
		var comps []string
		for _, x := range s.Components {
			comps = append(comps, x.Product+"@"+x.Version)
		}
		if s.Product != c.product || s.Version != c.version || strings.Join(comps, ",") != strings.Join(c.components, ",") || s.OS != c.os {
			t.Errorf("%s: got %q %q %v os %q", c.name, s.Product, s.Version, comps, s.OS)
		}
	}
}

func TestNoCVEProductsHaveNoCPE(t *testing.T) {
	s := model.Service{Port: 1433, Banner: "MSSQL prelogin version=15.0.2000 encryption=off"}
	Identify(&s)
	if s.CPE != "" {
		t.Fatalf("SQL Server builds are not NVD versions, yet got CPE %q", s.CPE)
	}
}

func TestNTPVersionSplitsPatchLevel(t *testing.T) {
	if got := BuildCPE("ntp", "ntp", "4.2.8p15"); got != "cpe:2.3:a:ntp:ntp:4.2.8:p15:*:*:*:*:*:*" {
		t.Fatal(got)
	}
}

func TestSSHPackage(t *testing.T) {
	cases := []struct{ banner, distro, release, pkg string }{
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "ubuntu", "22.04", "1:8.9p1-3ubuntu0.10"},
		{"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "debian", "12", "1:9.2p1-2+deb12u3"},
		{"SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2", "debian", "10", "1:7.9p1-10+deb10u2"},
		{"SSH-2.0-OpenSSH_8.4p1 Debian-5", "debian", "11", "1:8.4p1-5"},
		{"SSH-2.0-OpenSSH_9.6", "", "", ""},
		{"SSH-2.0-OpenSSH_7.0p1 Ubuntu-1", "", "", ""}, // no Ubuntu release shipped 7.0p1
	}
	for _, c := range cases {
		d, r, p, ok := SSHPackage(c.banner)
		if ok != (c.distro != "") || d != c.distro || r != c.release || p != c.pkg {
			t.Errorf("%s: got %q %q %q %v", c.banner, d, r, p, ok)
		}
	}
	if got := OSFromBanner("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"); got != "Ubuntu 20.04" {
		t.Errorf("OS: %q", got)
	}
}

func TestWindowsName(t *testing.T) {
	for _, c := range []struct {
		maj, min, build int
		want            string
	}{
		{6, 1, 7601, "Windows 7 or Server 2008 R2"},
		{10, 0, 17763, "Windows 10 1809 or Server 2019"},
		{10, 0, 20348, "Windows Server 2022"},
		{10, 0, 22631, "Windows 11"},
	} {
		if got := WindowsName(c.maj, c.min, c.build); got != c.want {
			t.Errorf("%d.%d.%d: %q", c.maj, c.min, c.build, got)
		}
	}
}

func TestParseRejectsBadRules(t *testing.T) {
	bad := []string{
		"- product: X\n  cpe: a:x\n  match: x\n",                                       // cpe not part:vendor:product
		"- product: X\n  cpe: a:x:y\n  match: '('\n",                                   // bad regex
		"- product: X\n  cpe: a:x:y\n  match: x\n  in: header\n",                       // unknown in
		"- product: X\n  cpe: a:x:y\n  match: x\n  bogus: 1\n",                         // unknown key
		"- product: X\n  cpe: a:x:y\n  match: x\n  probe: {path: x, version: '(.)'}\n", // path without /
		"- product: X\n  cpe: a:x:y\n  match: x\n  probe: {path: /x, version: 'x'}\n",  // no group
	}
	for _, b := range bad {
		if _, err := Parse([]byte(b)); err == nil {
			t.Errorf("accepted:\n%s", b)
		}
	}
}

func TestLoadAddsRulesFirst(t *testing.T) {
	dir := t.TempDir()
	rule := "- product: Acme Gateway\n  cpe: a:acme:gateway\n  match: 'AcmeGW/([\\d.]+)'\n"
	if err := os.WriteFile(filepath.Join(dir, "acme.yaml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	mu.RLock()
	saved := rules
	mu.RUnlock()
	t.Cleanup(func() { mu.Lock(); rules = saved; mu.Unlock() })
	if n, err := Load(dir); err != nil || n != 1 {
		t.Fatalf("load: %d %v", n, err)
	}
	s := model.Service{Banner: "HTTP/1.1 200 OK\r\nServer: AcmeGW/2.1\r\n"}
	Identify(&s)
	if s.Product != "Acme Gateway" || s.CPE != "cpe:2.3:a:acme:gateway:2.1:*:*:*:*:*:*:*" {
		t.Fatalf("got %q %q", s.Product, s.CPE)
	}
}

func TestProbeAndSetVersion(t *testing.T) {
	s := model.Service{Banner: "HTTP/1.1 200 OK\r\n\r\n", Body: "<title>Grafana</title>"}
	Identify(&s)
	p, r, ok := ProbeFor("Grafana")
	if s.Product != "Grafana" || !ok || p.Path != "/api/health" {
		t.Fatalf("got %q %v", s.Product, ok)
	}
	m := p.Version.FindStringSubmatch(`{"commit":"x","database":"ok","version":"9.5.2"}`)
	SetVersion(&s, r, m[1])
	if s.Version != "9.5.2" || s.CPE != "cpe:2.3:a:grafana:grafana:9.5.2:*:*:*:*:*:*:*" {
		t.Fatalf("got %q %q", s.Version, s.CPE)
	}
}

func FuzzIdentifyAll(f *testing.F) {
	f.Add("HTTP/1.1 200 OK\r\nServer: Apache/2.4.1 OpenSSL/1.0.2k\r\n", "<title>x</title>")
	f.Fuzz(func(t *testing.T, banner, body string) {
		s := model.Service{Banner: banner, Body: body}
		Identify(&s)
		if s.Version != "" && model.SafeVersion(s.Version) != s.Version {
			t.Fatalf("unsafe version %q", s.Version)
		}
	})
}
