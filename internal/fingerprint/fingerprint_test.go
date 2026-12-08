// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package fingerprint

import (
	"testing"

	"github.com/jrsamsanchez/vigil/internal/model"
)

func TestIdentify(t *testing.T) {
	cases := []struct {
		banner, product, version, cpe, distro string
	}{
		{"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "OpenSSH", "8.9p1", "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*", "Ubuntu"},
		{"SSH-2.0-OpenSSH_9.6", "OpenSSH", "9.6", "cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*", ""},
		{"HTTP/1.1 200 OK\r\nDate: x\r\nServer: Apache/2.4.49 (Unix)\r\n", "Apache HTTP Server", "2.4.49", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", ""},
		{"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\n", "nginx", "1.18.0", "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*", "Ubuntu"},
		{"220 (vsFTPd 3.0.3)", "vsftpd", "3.0.3", "cpe:2.3:a:beasts:vsftpd:3.0.3:*:*:*:*:*:*:*", ""},
		{"220 mail.example.com ESMTP Exim 4.94.2 Ubuntu", "Exim", "4.94.2", "cpe:2.3:a:exim:exim:4.94.2:*:*:*:*:*:*:*", "Ubuntu"},
		// Regression: "for_Windows_9.5" was taken as the version and then
		// matched every CVE with only an upper bound.
		{"SSH-2.0-OpenSSH_for_Windows_9.5", "OpenSSH", "9.5", "cpe:2.3:a:openbsd:openssh:9.5:*:*:*:*:*:*:*", "Windows"},
		{"SSH-2.0-OpenSSH_for_Windows_8.1p1", "OpenSSH", "8.1p1", "cpe:2.3:a:openbsd:openssh:8.1:p1:*:*:*:*:*:*", "Windows"},
		{"SSH-2.0-OpenSSH_for_Windows", "OpenSSH", "", "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "Windows"},
		{"SSH-2.0-OpenSSH_custom", "OpenSSH", "", "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", ""},
		{"220 ProFTPD 1.3.5a Server (Debian)", "ProFTPD", "1.3.5a", "cpe:2.3:a:proftpd:proftpd:1.3.5a:*:*:*:*:*:*:*", "Debian"},
		{"J\n5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1", "MariaDB", "10.6.12", "cpe:2.3:a:mariadb:mariadb:10.6.12:*:*:*:*:*:*:*", "Ubuntu"},
	}
	for _, c := range cases {
		s := model.Service{Banner: c.banner}
		Identify(&s)
		if s.Product != c.product || s.Version != c.version || s.CPE != c.cpe || s.Distro != c.distro {
			t.Errorf("%q: got %q %q %q %q", c.banner, s.Product, s.Version, s.CPE, s.Distro)
		}
	}
}

func TestIdentifyUnknown(t *testing.T) {
	s := model.Service{Banner: "hello"}
	Identify(&s)
	if s.Product != "" || s.CPE != "" {
		t.Fatalf("identified %q", s.Product)
	}
}

func TestHasVersion(t *testing.T) {
	if HasVersion(BuildCPE("postfix", "postfix", "")) {
		t.Error("a CPE without a version counted as versioned")
	}
	if !HasVersion(BuildCPE("exim", "exim", "4.94")) {
		t.Error("a versioned CPE did not count")
	}
}

func FuzzIdentify(f *testing.F) {
	for _, s := range []string{"SSH-2.0-OpenSSH_8.9p1", "Server: Apache/2.4.49", "220 ProFTPD 1.3.5e", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, banner string) {
		s := model.Service{Banner: banner}
		Identify(&s)
		if s.CPE != "" && s.Product == "" {
			t.Fatal("CPE without a product")
		}
	})
}
