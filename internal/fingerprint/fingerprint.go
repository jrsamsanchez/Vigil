// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package fingerprint identifies product and version from service banners
// and maps them to CPE 2.3 names so they can be matched against CVE data.
package fingerprint

import (
	"regexp"
	"strings"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// Rule maps a banner pattern to a product. The first capture group of
// Pattern must be the version, when one is present.
type Rule struct {
	Product    string
	Vendor     string // CPE vendor
	CPEProduct string // CPE product
	Pattern    *regexp.Regexp
	Confidence float64
}

// Rules is the built-in fingerprint database. Order matters: first match wins.
var Rules = []Rule{
	{"OpenSSH", "openbsd", "openssh", regexp.MustCompile(`SSH-[\d.]+-OpenSSH_(?:for_Windows_)?([\w.]+)`), 0.95},
	{"Dropbear SSH", "dropbear_ssh_project", "dropbear_ssh", regexp.MustCompile(`SSH-[\d.]+-dropbear_([\d.]+)`), 0.95},
	{"Apache HTTP Server", "apache", "http_server", regexp.MustCompile(`(?mi)^Server:\s*Apache/([\d.]+)`), 0.9},
	{"nginx", "f5", "nginx", regexp.MustCompile(`(?mi)^Server:\s*nginx/([\d.]+)`), 0.9},
	{"Microsoft IIS", "microsoft", "internet_information_services", regexp.MustCompile(`(?mi)^Server:\s*Microsoft-IIS/([\d.]+)`), 0.9},
	{"lighttpd", "lighttpd", "lighttpd", regexp.MustCompile(`(?mi)^Server:\s*lighttpd/([\d.]+)`), 0.9},
	{"Caddy", "caddyserver", "caddy", regexp.MustCompile(`(?mi)^Server:\s*Caddy()`), 0.7},
	{"Jetty", "eclipse", "jetty", regexp.MustCompile(`(?mi)^Server:\s*Jetty\(([\d.]+)`), 0.85},
	{"vsftpd", "beasts", "vsftpd", regexp.MustCompile(`(?i)vsFTPd ([\d.]+)`), 0.9},
	{"ProFTPD", "proftpd", "proftpd", regexp.MustCompile(`ProFTPD ([\d.]+[a-z]?)`), 0.9},
	{"Pure-FTPd", "pureftpd", "pure-ftpd", regexp.MustCompile(`Pure-FTPd()`), 0.7},
	{"Exim", "exim", "exim", regexp.MustCompile(`ESMTP Exim ([\d.]+)`), 0.9},
	{"Postfix", "postfix", "postfix", regexp.MustCompile(`ESMTP Postfix()`), 0.7},
	{"MariaDB", "mariadb", "mariadb", regexp.MustCompile(`(?:5\.5\.5-)?(\d+\.\d+\.\d+)-[\w.~+-]*MariaDB`), 0.9},
	{"MySQL", "oracle", "mysql", regexp.MustCompile(`(\d+\.\d+\.\d+)[\w.-]*.{0,60}?(?:mysql_native_password|caching_sha2_password)`), 0.8},
	{"Redis", "redis", "redis", regexp.MustCompile(`redis_version:([\d.]+)`), 0.95},
	{"Docker Engine API", "docker", "engine", regexp.MustCompile(`(?mi)^Server:\s*Docker/([\d.]+)`), 0.9},
}

// Identify fills Product, Version, CPE and Confidence on svc from its banner.
// It leaves svc unchanged when nothing matches.
func Identify(svc *model.Service) {
	if svc.Banner == "" {
		return
	}
	for _, r := range Rules {
		m := r.Pattern.FindStringSubmatch(svc.Banner)
		if m == nil {
			continue
		}
		svc.Product = r.Product
		svc.Confidence = r.Confidence
		if len(m) > 1 {
			// Banners are untrusted: a version must look like one.
			svc.Version = model.SafeVersion(m[1])
		}
		svc.CPE = BuildCPE(r.Vendor, r.CPEProduct, svc.Version)
		svc.Distro = Distro(svc.Banner)
		if r.Product == "OpenSSH" && strings.Contains(svc.Banner, "OpenSSH_for_Windows") {
			// Microsoft's port has its own version line and backports
			// fixes, so upstream CVE ranges only suggest a problem.
			svc.Distro = "Windows"
		}
		return
	}
}

// BuildCPE returns a CPE 2.3 application name. OpenSSH-style versions such
// as "8.9p1" are split into version "8.9" and update "p1", as NVD records them.
// An empty version yields a wildcard CPE, which is not precise enough for CVE
// matching and is flagged by callers.
func BuildCPE(vendor, product, version string) string {
	ver, update := "*", "*"
	if version != "" {
		ver = version
		if i := strings.IndexAny(version, "p"); i > 0 && vendor == "openbsd" {
			ver, update = version[:i], version[i:]
		}
	}
	return "cpe:2.3:a:" + vendor + ":" + product + ":" + escape(ver) + ":" + escape(update) + ":*:*:*:*:*:*"
}

// HasVersion reports whether a CPE names a concrete version.
func HasVersion(cpe string) bool {
	parts := strings.Split(cpe, ":")
	return len(parts) > 5 && parts[5] != "*" && parts[5] != "-" && parts[5] != ""
}

func escape(s string) string {
	if s == "*" {
		return s
	}
	r := strings.NewReplacer(":", `\:`, "*", `\*`, "?", `\?`)
	return r.Replace(s)
}

var distroPattern = regexp.MustCompile(`(?i)(ubuntu|debian|deb\d+u\d+|raspbian|red ?hat|rhel\d|\.el\d+|centos|rocky|almalinux|fedora|suse|amzn|amazon linux|alpine)`)

var distroNames = map[string]string{
	"ubuntu": "Ubuntu", "debian": "Debian", "raspbian": "Raspbian", "redhat": "Red Hat",
	"red hat": "Red Hat", "rhel": "Red Hat", "centos": "CentOS", "rocky": "Rocky Linux",
	"almalinux": "AlmaLinux", "fedora": "Fedora", "suse": "SUSE", "amzn": "Amazon Linux",
	"amazon linux": "Amazon Linux", "alpine": "Alpine",
}

// Distro returns the distribution a banner names, or "".
func Distro(banner string) string {
	m := distroPattern.FindStringSubmatch(banner)
	if m == nil {
		return ""
	}
	k := strings.ToLower(m[1])
	if n, ok := distroNames[k]; ok {
		return n
	}
	switch {
	case strings.HasPrefix(k, "deb"):
		return "Debian"
	case strings.HasPrefix(k, ".el"), strings.HasPrefix(k, "rhel"):
		return "Red Hat"
	}
	return m[1]
}
