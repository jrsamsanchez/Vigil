// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package checks runs safe, non-intrusive checks against discovered
// services. A check may read what a service already showed (banner, TLS
// certificate) or send one harmless, read-only request. No check changes
// state on the target, guesses passwords or exploits anything.
package checks

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// Check inspects one service and returns zero or more findings.
type Check struct {
	ID    string
	Title string
	// Active checks send a request to the target; passive ones only read
	// what discovery already collected.
	Active bool
	// CVE, when set, is put on the check's findings.
	CVE string
	Run func(ctx context.Context, svc *model.Service, env Env) []model.Finding
}

// Env carries what a check may need besides the service.
type Env struct {
	Now     time.Time
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// All returns every check a scan runs: the built-in ones written in Go,
// then the YAML rules (built-in and loaded).
func All() []Check {
	rulesMu.RLock()
	defer rulesMu.RUnlock()
	return append(builtinChecks(), ruleList...)
}

func builtinChecks() []Check { return append(append([]Check(nil), goChecks...), protocolChecks...) }

// goChecks are the first checks Vigil had.
var goChecks = []Check{
	{ID: "vigil-telnet", Title: "Telnet service exposed", Run: telnet},
	{ID: "vigil-ftp-cleartext", Title: "FTP without TLS", Run: ftpCleartext},
	{ID: "vigil-tls-expired", Title: "TLS certificate expired or expiring", Run: tlsExpiry},
	{ID: "vigil-tls-old", Title: "Outdated TLS version", Run: tlsOld},
	{ID: "vigil-docker-api", Title: "Docker Engine API without TLS", Run: dockerAPI},
	{ID: "vigil-redis-noauth", Title: "Redis server without a password", Active: true, Run: redisNoAuth},
	{ID: "vigil-http-trace", Title: "HTTP TRACE method enabled", Active: true, Run: httpTrace},
}

// Run executes every check on every service. Passive-only mode skips checks
// that send requests.
func Run(ctx context.Context, svcs []model.Service, passiveOnly bool, env Env) []model.Finding {
	env = env.withDefaults()
	var out []model.Finding
	all := All()
	for i := range svcs {
		for _, c := range all {
			if passiveOnly && c.Active {
				continue
			}
			if ctx.Err() != nil {
				return out
			}
			for _, f := range c.Run(ctx, &svcs[i], env) {
				// A check that reports several things sets its own ID
				// for each (vigil-eol-php), so they don't collide.
				id := c.ID
				if f.ID != "" {
					id = f.ID
				}
				f.ID = fmt.Sprintf("%s:%d:%s", svcs[i].Host, svcs[i].Port, id)
				f.Host, f.IP, f.Port = svcs[i].Host, svcs[i].IP, svcs[i].Port
				if svcs[i].Protocol == "udp" {
					f.Protocol = "udp"
				}
				if f.Product == "" && svcs[i].Product != "" {
					f.Product, f.Version = svcs[i].Product, svcs[i].Version
				}
				f.Source = "vigil-check"
				if f.Confidence == "" {
					f.Confidence = model.ConfidenceConfirmed
				}
				if f.Title == "" {
					f.Title = c.Title
				}
				if f.CVE == "" {
					f.CVE = c.CVE
				}
				f.FirstSeen = env.Now
				out = append(out, f)
			}
		}
	}
	return out
}

func (env Env) withDefaults() Env {
	if env.Now.IsZero() {
		env.Now = time.Now()
	}
	if env.Timeout == 0 {
		env.Timeout = 3 * time.Second
	}
	if env.Dial == nil {
		d := &net.Dialer{Timeout: env.Timeout}
		env.Dial = d.DialContext
	}
	return env
}

func finding(sev model.Severity, cvss float64, evidence, fix string) []model.Finding {
	return []model.Finding{{Severity: sev, CVSS: cvss, Evidence: evidence, Remediation: fix}}
}

func telnet(_ context.Context, s *model.Service, _ Env) []model.Finding {
	if s.Port != 23 {
		return nil
	}
	return finding(model.SevMedium, 6.5, "TCP 23 accepts connections",
		"Turn off Telnet and use SSH; Telnet sends passwords in clear text.")
}

func ftpCleartext(_ context.Context, s *model.Service, _ Env) []model.Finding {
	if s.TLS != nil || !strings.HasPrefix(s.Banner, "220") || (s.Port != 21 && !strings.Contains(strings.ToLower(s.Banner), "ftp")) {
		return nil
	}
	return finding(model.SevLow, 3.7, "FTP greeting: "+firstLine(s.Banner),
		"Require FTPS or move to SFTP; plain FTP sends passwords in clear text.")
}

func tlsExpiry(_ context.Context, s *model.Service, env Env) []model.Finding {
	if s.TLS == nil || s.TLS.NotAfter.IsZero() {
		return nil
	}
	left := s.TLS.NotAfter.Sub(env.Now)
	ev := "certificate for " + s.TLS.Subject + " valid until " + s.TLS.NotAfter.UTC().Format("2006-01-02")
	switch {
	case left < 0:
		return []model.Finding{{Title: "TLS certificate expired", Severity: model.SevMedium, CVSS: 5.3, Evidence: ev,
			Remediation: "Renew the certificate and install it on this service."}}
	case left < 30*24*time.Hour:
		return []model.Finding{{Title: "TLS certificate expires within 30 days", Severity: model.SevLow, CVSS: 0, Evidence: ev,
			Remediation: "Renew the certificate before it expires."}}
	}
	return nil
}

func tlsOld(_ context.Context, s *model.Service, _ Env) []model.Finding {
	if s.TLS == nil {
		return nil
	}
	switch s.TLS.Version {
	case "TLS 1.0", "TLS 1.1", "SSLv3":
		return finding(model.SevMedium, 5.9, "highest version offered: "+s.TLS.Version,
			"Allow TLS 1.2 and 1.3 only.")
	}
	return nil
}

// dockerServer and dockerAPIVersion are the two response headers every
// Docker Engine API answer carries. Both must be present as real header
// lines: an Api-Version header alone is common on other HTTP APIs.
var (
	dockerServer     = regexp.MustCompile(`(?im)^Server:[ \t]*Docker/\d`)
	dockerAPIVersion = regexp.MustCompile(`(?im)^Api-Version:[ \t]*\d+\.\d+[ \t]*$`)
)

func dockerAPI(_ context.Context, s *model.Service, _ Env) []model.Finding {
	if s.TLS != nil || !strings.HasPrefix(s.Banner, "HTTP/") {
		return nil
	}
	head, _, _ := strings.Cut(s.Banner, "\n\n") // header block only (banners use \n line ends)
	if i := strings.Index(head, "\r\n\r\n"); i >= 0 {
		head = head[:i]
	}
	head = strings.ReplaceAll(head, "\r", "")
	if !dockerServer.MatchString(head) || !dockerAPIVersion.MatchString(head) {
		return nil
	}
	return finding(model.SevCritical, 10.0, "Docker Engine API answered over plain HTTP on TCP "+strconv.Itoa(s.Port),
		"Do not expose the Docker API on the network; if you must, require TLS client certificates (dockerd --tlsverify).")
}

// redisNoAuth sends the read-only INFO server command.
func redisNoAuth(ctx context.Context, s *model.Service, env Env) []model.Finding {
	// Redis answers the banner grab's HTTP request with a RESP error line.
	if s.Port != 6379 && !strings.Contains(strings.ToLower(s.Banner), "redis") && !strings.HasPrefix(s.Banner, "-ERR") {
		return nil
	}
	resp := exchange(ctx, s, env, "INFO server\r\n", func(got string) bool {
		// Bulk reply: $<len>\r\n<body>\r\n, or an -ERR/-NOAUTH line.
		if strings.HasPrefix(got, "-") {
			return strings.Contains(got, "\r\n")
		}
		i := strings.Index(got, "\r\n")
		if !strings.HasPrefix(got, "$") || i < 0 {
			return false
		}
		n, err := strconv.Atoi(got[1:i])
		return err != nil || len(got) >= i+2+n
	})
	if !strings.Contains(resp, "redis_version:") {
		return nil
	}
	// The version is what the host says: keep it only if it looks like one.
	if v := model.SafeVersion(between(resp, "redis_version:", "\r\n")); v != "" && (s.Product == "" || s.Product == "Redis") && s.Version == "" {
		s.Product, s.Version = "Redis", v
		s.CPE = "cpe:2.3:a:redis:redis:" + v + ":*:*:*:*:*:*:*"
		s.Confidence = 0.95
	}
	return finding(model.SevHigh, 7.5, "INFO answered without authentication",
		"Set a password (requirepass or ACL users) and bind Redis to trusted addresses only.")
}

// httpTrace sends one TRACE request and looks for the echoed marker header.
func httpTrace(ctx context.Context, s *model.Service, env Env) []model.Finding {
	if s.TLS != nil || !strings.HasPrefix(s.Banner, "HTTP/") {
		return nil
	}
	const marker = "X-Vigil-Trace: 1"
	resp := exchange(ctx, s, env, "TRACE / HTTP/1.0\r\nHost: "+s.Host+"\r\n"+marker+"\r\n\r\n", nil)
	if strings.HasPrefix(resp, "HTTP/1.") && strings.Contains(firstLine(resp), " 200") && strings.Contains(resp, marker) {
		return finding(model.SevMedium, 5.8, "TRACE / echoed the request headers",
			"Turn TRACE off (Apache: TraceEnable off; nginx rejects it by default).")
	}
	return nil
}

// exchange sends req and reads the answer until done reports true, or EOF,
// the deadline or 8 KB.
func exchange(ctx context.Context, s *model.Service, env Env, req string, done func(string) bool) string {
	ip := s.IP
	if ip == "" {
		ip = s.Host
	}
	c, err := env.Dial(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(s.Port)))
	if err != nil {
		return ""
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(env.Timeout))
	if _, err := c.Write([]byte(req)); err != nil {
		return ""
	}
	r := bufio.NewReader(c)
	var b strings.Builder
	buf := make([]byte, 1024)
	for b.Len() < 8192 {
		n, err := r.Read(buf)
		b.Write(buf[:n])
		if err != nil || (done != nil && done(b.String())) {
			break
		}
	}
	return b.String()
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	if j := strings.Index(s, b); j >= 0 {
		s = s[:j]
	}
	return strings.TrimSpace(s)
}
