// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"context"
	"crypto/tls"
	"embed"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// Checks can also be written as data: YAML files in the rules folder
// (built in) or a folder the operator adds with Load. A rule says which
// services it applies to, at most one read-only request to send, and what
// in the answer shows the weakness. See docs/checks.md.

//go:embed rules/*.yaml
var builtinRules embed.FS

// RuleFile is a check as written in YAML.
type RuleFile struct {
	ID          string   `yaml:"id"`
	Title       string   `yaml:"title"`
	Severity    string   `yaml:"severity"`
	CVSS        float64  `yaml:"cvss"`
	CVE         string   `yaml:"cve"`
	Confidence  string   `yaml:"confidence"`
	When        When     `yaml:"when"`
	Request     *Request `yaml:"request"`
	Match       Match    `yaml:"match"`
	Evidence    string   `yaml:"evidence"`
	Remediation string   `yaml:"remediation"`
	References  []string `yaml:"references"`
}

// When selects the services a rule applies to. Every field set must hold.
type When struct {
	HTTP     *bool  `yaml:"http"`     // the service answered HTTP
	TLS      *bool  `yaml:"tls"`      // the service speaks TLS
	Protocol string `yaml:"protocol"` // tcp or udp
	Ports    []int  `yaml:"ports"`
	Product  string `yaml:"product"` // regular expression on the product (and components)
	Banner   string `yaml:"banner"`  // regular expression on the banner
	Body     string `yaml:"body"`    // regular expression on the first page
	Title    string `yaml:"title"`   // regular expression on the page title
	Fact     string `yaml:"fact"`    // name=value a probe recorded (value may be a regular expression)
}

// Request is the one request an active rule sends.
type Request struct {
	// HTTP: Method is GET, HEAD or OPTIONS (the only methods allowed: none
	// changes anything), Path starts with /.
	Method  string            `yaml:"method"`
	Path    string            `yaml:"path"`
	Headers map[string]string `yaml:"headers"`
	// Send is a raw TCP message, for non-HTTP services.
	Send string `yaml:"send"`
}

// Match says what in the answer (or, for a passive rule, in what the
// service already showed) proves the finding. Every field set must hold.
type Match struct {
	Status      []int  `yaml:"status"`
	Body        string `yaml:"body"`
	NotBody     string `yaml:"not_body"`
	Header      string `yaml:"header"`
	NotHeader   string `yaml:"not_header"`
	Response    string `yaml:"response"`     // raw TCP answer
	NotResponse string `yaml:"not_response"` // raw TCP answer must not match
}

type compiledRule struct {
	RuleFile
	product, banner, body, title         *regexp.Regexp
	factKey                              string
	factVal                              *regexp.Regexp
	mBody, mNotBody, mHeader, mNotHeader *regexp.Regexp
	mResponse, mNotResponse              *regexp.Regexp
	severity                             model.Severity
	method                               string
}

var (
	rulesMu  sync.RWMutex
	ruleList []Check
)

func init() {
	cs, err := loadRules(builtinRules, "rules")
	if err != nil {
		panic("vigil: built-in checks: " + err.Error())
	}
	ruleList = cs
}

// Load adds the checks in every .yaml file of dir to the ones a scan runs.
func Load(dir string) (int, error) {
	cs, err := loadRules(os.DirFS(dir), ".")
	if err != nil {
		return 0, err
	}
	rulesMu.Lock()
	defer rulesMu.Unlock()
	seen := map[string]bool{}
	for _, c := range append(builtinChecks(), ruleList...) {
		seen[c.ID] = true
	}
	for _, c := range cs {
		if seen[c.ID] {
			return 0, fmt.Errorf("check %s: the ID is already used", c.ID)
		}
	}
	ruleList = append(ruleList, cs...)
	return len(cs), nil
}

func loadRules(fsys fs.FS, dir string) ([]Check, error) {
	names, err := fs.Glob(fsys, filepath.ToSlash(filepath.Join(dir, "*.yaml")))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []Check
	ids := map[string]bool{}
	for _, n := range names {
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, err
		}
		cs, err := ParseRules(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		for _, c := range cs {
			if ids[c.ID] {
				return nil, fmt.Errorf("%s: check %s is defined twice", n, c.ID)
			}
			ids[c.ID] = true
		}
		out = append(out, cs...)
	}
	return out, nil
}

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,80}$`)

// ParseRules reads a YAML list of checks.
func ParseRules(b []byte) ([]Check, error) {
	var raw []RuleFile
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	var out []Check
	for _, r := range raw {
		cr, err := compile(r)
		if err != nil {
			return nil, fmt.Errorf("check %q: %w", r.ID, err)
		}
		out = append(out, Check{ID: r.ID, Title: r.Title, Active: r.Request != nil, Run: cr.run})
	}
	return out, nil
}

func compile(r RuleFile) (*compiledRule, error) {
	if !idPattern.MatchString(r.ID) {
		return nil, fmt.Errorf("id must be lowercase letters, digits and dashes")
	}
	if r.Title == "" || r.Remediation == "" {
		return nil, fmt.Errorf("needs a title and a remediation")
	}
	c := &compiledRule{RuleFile: r}
	switch model.Severity(r.Severity) {
	case model.SevCritical, model.SevHigh, model.SevMedium, model.SevLow, model.SevInfo:
		c.severity = model.Severity(r.Severity)
	default:
		return nil, fmt.Errorf("severity must be critical, high, medium, low or info")
	}
	if r.CVSS < 0 || r.CVSS > 10 {
		return nil, fmt.Errorf("cvss must be between 0 and 10")
	}
	switch r.Confidence {
	case "", model.ConfidenceConfirmed, model.ConfidenceVersion, model.ConfidenceVersionOnly:
	default:
		return nil, fmt.Errorf("confidence must be confirmed, version or version_only")
	}
	var err error
	re := func(s string) *regexp.Regexp {
		if s == "" || err != nil {
			return nil
		}
		var x *regexp.Regexp
		x, err = regexp.Compile(s)
		return x
	}
	c.product, c.banner, c.body, c.title = re(r.When.Product), re(r.When.Banner), re(r.When.Body), re(r.When.Title)
	c.mBody, c.mNotBody, c.mHeader, c.mNotHeader = re(r.Match.Body), re(r.Match.NotBody), re(r.Match.Header), re(r.Match.NotHeader)
	c.mResponse, c.mNotResponse = re(r.Match.Response), re(r.Match.NotResponse)
	if r.When.Fact != "" {
		k, v, _ := strings.Cut(r.When.Fact, "=")
		c.factKey, c.factVal = k, re("^(?:"+v+")$")
	}
	if err != nil {
		return nil, err
	}
	if r.Request != nil {
		q := r.Request
		switch {
		case q.Send != "" && (q.Path != "" || q.Method != ""):
			return nil, fmt.Errorf("a request is either HTTP (method, path) or raw (send), not both")
		case q.Send != "":
			if len(q.Send) > 1024 {
				return nil, fmt.Errorf("send is limited to 1 KB")
			}
		default:
			c.method = strings.ToUpper(q.Method)
			if c.method == "" {
				c.method = http.MethodGet
			}
			// Only methods that change nothing on the server.
			if c.method != http.MethodGet && c.method != http.MethodHead && c.method != http.MethodOptions {
				return nil, fmt.Errorf("method must be GET, HEAD or OPTIONS")
			}
			if !strings.HasPrefix(q.Path, "/") || strings.ContainsAny(q.Path, " \r\n") {
				return nil, fmt.Errorf("path must start with / and have no spaces")
			}
			for k, v := range q.Headers {
				if strings.ContainsAny(k+v, "\r\n") || strings.EqualFold(k, "Host") {
					return nil, fmt.Errorf("header %q is not allowed", k)
				}
			}
		}
	} else if r.Match.Status != nil {
		return nil, fmt.Errorf("status needs a request")
	}
	if (r.Request == nil || r.Request.Send == "") && (c.mResponse != nil || c.mNotResponse != nil) {
		return nil, fmt.Errorf("response needs a raw request")
	}
	return c, nil
}

func isHTTP(s *model.Service) bool { return strings.HasPrefix(s.Banner, "HTTP/") }

func (c *compiledRule) applies(s *model.Service) bool {
	w := c.When
	if w.HTTP != nil && *w.HTTP != isHTTP(s) {
		return false
	}
	if w.TLS != nil && *w.TLS != (s.TLS != nil) {
		return false
	}
	proto := s.Protocol
	if proto == "" {
		proto = "tcp"
	}
	if w.Protocol != "" && w.Protocol != proto {
		return false
	}
	if len(w.Ports) > 0 && !containsInt(w.Ports, s.Port) {
		return false
	}
	if c.product != nil {
		ok := c.product.MatchString(s.Product)
		for _, comp := range s.Components {
			ok = ok || c.product.MatchString(comp.Product)
		}
		if !ok {
			return false
		}
	}
	if c.banner != nil && !c.banner.MatchString(s.Banner) {
		return false
	}
	if c.body != nil && !c.body.MatchString(s.Body) {
		return false
	}
	if c.title != nil && !c.title.MatchString(s.Title) {
		return false
	}
	if c.factKey != "" && !c.factVal.MatchString(s.Fact(c.factKey)) {
		return false
	}
	return true
}

func (c *compiledRule) run(ctx context.Context, s *model.Service, env Env) []model.Finding {
	if !c.applies(s) {
		return nil
	}
	f := model.Finding{Severity: c.severity, CVSS: c.CVSS, CVE: c.CVE, Confidence: c.Confidence,
		Remediation: c.Remediation, Evidence: c.Evidence}
	if len(c.References) > 0 {
		f.Remediation += " See " + strings.Join(c.References, " , ") + "."
	}
	switch {
	case c.Request == nil:
		// Passive: the match reads what discovery saw.
		head, body := splitHTTP(s.Banner, s.Body)
		if !c.matchHTTP(0, head, body, false) {
			return nil
		}
		if f.Evidence == "" {
			f.Evidence = "seen in the service's answer: " + firstLine(s.Banner)
		}
	case c.Request.Send != "":
		resp := exchange(ctx, s, env, c.Request.Send, nil)
		if resp == "" || (c.mResponse != nil && !c.mResponse.MatchString(resp)) || (c.mNotResponse != nil && c.mNotResponse.MatchString(resp)) {
			return nil
		}
		if f.Evidence == "" {
			f.Evidence = "the service answered: " + firstLine(model.Printable(resp))
		}
	default:
		if !isHTTP(s) {
			return nil
		}
		status, head, body, err := httpRequest(ctx, s, env, c.method, c.Request.Path, c.Request.Headers)
		if err != nil || !c.matchHTTP(status, head, body, true) {
			return nil
		}
		ev := c.method + " " + c.Request.Path + " answered " + strconv.Itoa(status)
		if f.Evidence != "" {
			ev += ": " + f.Evidence
		}
		f.Evidence = ev
	}
	return []model.Finding{f}
}

func (c *compiledRule) matchHTTP(status int, head, body string, active bool) bool {
	if active && len(c.Match.Status) > 0 && !containsInt(c.Match.Status, status) {
		return false
	}
	if c.mBody != nil && !c.mBody.MatchString(body) {
		return false
	}
	if c.mNotBody != nil && c.mNotBody.MatchString(body) {
		return false
	}
	if c.mHeader != nil && !c.mHeader.MatchString(head) {
		return false
	}
	if c.mNotHeader != nil && c.mNotHeader.MatchString(head) {
		return false
	}
	return true
}

// splitHTTP returns the header block of a banner and the body.
func splitHTTP(banner, body string) (string, string) {
	head := banner
	if i := strings.Index(head, "\r\n\r\n"); i >= 0 {
		head = head[:i]
	} else if i := strings.Index(head, "\n\n"); i >= 0 {
		head = head[:i]
	}
	return head, body
}

// httpRequest sends one request to the service's own address and port,
// never following redirects (which could lead off the scope).
func httpRequest(ctx context.Context, s *model.Service, env Env, method, path string, hdr map[string]string) (int, string, string, error) {
	ip := s.IP
	if ip == "" {
		ip = s.Host
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(s.Port))
	scheme := "http"
	if s.TLS != nil {
		scheme = "https"
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			// Always the scanned address, whatever the URL says.
			return env.Dial(ctx, "tcp", addr)
		},
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}, //nolint:gosec // inspection only
		DisableKeepAlives: true,
		Proxy:             nil,
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: env.Timeout + 2*time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, method, scheme+"://"+addr+path, nil)
	if err != nil {
		return 0, "", "", err
	}
	if s.Host != "" && s.Host != s.IP {
		req.Host = s.Host
	}
	req.Header.Set("User-Agent", "vigil-scanner")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var head strings.Builder
	fmt.Fprintf(&head, "HTTP/%d.%d %s\n", resp.ProtoMajor, resp.ProtoMinor, resp.Status)
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range resp.Header[k] {
			head.WriteString(k + ": " + v + "\n")
		}
	}
	return resp.StatusCode, head.String(), string(b), nil // raw: favicons are hashed
}

func containsInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
