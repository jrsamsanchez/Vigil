// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package fingerprint identifies product and version from what services
// show (banners, HTTP headers and pages, protocol answers) and names them
// in CPE 2.3 form so they can be matched against CVE data.
//
// The rules are data: YAML files in the data folder, built into the binary,
// plus any folder an operator adds with Load. See docs/fingerprints.md.
package fingerprint

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/jrsamsanchez/vigil/internal/model"
)

//go:embed data/*.yaml
var builtin embed.FS

// Rule maps a pattern to a product.
type Rule struct {
	Product    string
	Part       string // CPE part: a (application), o (operating system), h (hardware)
	Vendor     string // CPE vendor
	CPEProduct string // CPE product
	// Pattern is matched against In. Its first capture group, when it
	// has one, is the version.
	Pattern *regexp.Regexp
	// In is what the pattern reads: "banner" (the service's first answer,
	// headers included), "body" (the start of a web page), "title" (the
	// page's title), "cert" (the TLS certificate's subject and issuer) or
	// "any".
	In         string
	Confidence float64
	// Component rules name software that runs inside or beside the
	// service (OpenSSL in an Apache header, PHP): they never become the
	// service's main product while another rule matches.
	Component bool
	// Ports, when set, limits the rule to these ports.
	Ports []int
	// Probe, when set, is one read-only HTTP GET that tells the version
	// when the first answer did not.
	Probe *Probe
	// OS, when set, names the operating system the match reveals.
	OS string
	// Fallback rules name a generic service ("DNS server") and apply only
	// when no other rule matched.
	Fallback bool
	// NoCVE marks products NVD does not name by version (such as SQL
	// Server, recorded by year): they are identified, and checked for end
	// of support, but not matched against CVE version ranges.
	NoCVE bool
}

// Probe is a version request for web applications.
type Probe struct {
	Path    string
	Version *regexp.Regexp
}

// ruleFile is a rule as written in YAML.
type ruleFile struct {
	Product    string  `yaml:"product"`
	CPE        string  `yaml:"cpe"` // part:vendor:product, such as a:apache:http_server
	Match      string  `yaml:"match"`
	In         string  `yaml:"in"`
	Confidence float64 `yaml:"confidence"`
	Component  bool    `yaml:"component"`
	Ports      []int   `yaml:"ports"`
	OS         string  `yaml:"os"`
	CVE        *bool   `yaml:"cve"`
	Fallback   bool    `yaml:"fallback"`
	Probe      *struct {
		Path    string `yaml:"path"`
		Version string `yaml:"version"`
	} `yaml:"probe"`
}

var (
	mu    sync.RWMutex
	rules []Rule
)

func init() {
	rs, err := loadFS(builtin, "data")
	if err != nil {
		panic("vigil: built-in fingerprints: " + err.Error())
	}
	rules = rs
}

// Rules returns the fingerprint rules in use, built-in ones first.
func Rules() []Rule {
	mu.RLock()
	defer mu.RUnlock()
	return rules
}

// Load adds the rules in every .yaml file of dir. Operators use it to
// teach Vigil products it does not know yet; their rules are tried before
// the built-in ones.
func Load(dir string) (int, error) {
	rs, err := loadFS(os.DirFS(dir), ".")
	if err != nil {
		return 0, err
	}
	mu.Lock()
	rules = append(rs, rules...)
	mu.Unlock()
	return len(rs), nil
}

func loadFS(fsys fs.FS, dir string) ([]Rule, error) {
	names, err := fs.Glob(fsys, filepath.ToSlash(filepath.Join(dir, "*.yaml")))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []Rule
	for _, n := range names {
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, err
		}
		rs, err := Parse(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		out = append(out, rs...)
	}
	return out, nil
}

// Parse reads a YAML list of rules.
func Parse(b []byte) ([]Rule, error) {
	var raw []ruleFile
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	out := make([]Rule, 0, len(raw))
	for i, r := range raw {
		part, vendor, product, ok := splitCPE(r.CPE)
		if r.Product == "" || !ok {
			return nil, fmt.Errorf("rule %d (%s): needs product and cpe as part:vendor:product", i+1, r.Product)
		}
		re, err := regexp.Compile(r.Match)
		if err != nil || r.Match == "" {
			return nil, fmt.Errorf("rule %d (%s): bad match: %v", i+1, r.Product, err)
		}
		switch r.In {
		case "":
			r.In = "banner"
		case "banner", "body", "title", "cert", "any":
		default:
			return nil, fmt.Errorf("rule %d (%s): in must be banner, body, title, cert or any", i+1, r.Product)
		}
		if r.Confidence == 0 {
			r.Confidence = 0.8
		}
		if r.Confidence < 0 || r.Confidence > 1 {
			return nil, fmt.Errorf("rule %d (%s): confidence must be between 0 and 1", i+1, r.Product)
		}
		rule := Rule{Product: r.Product, Part: part, Vendor: vendor, CPEProduct: product, Pattern: re, In: r.In,
			Confidence: r.Confidence, Component: r.Component, Ports: r.Ports, OS: r.OS,
			NoCVE: r.CVE != nil && !*r.CVE, Fallback: r.Fallback}
		if r.Probe != nil {
			if !strings.HasPrefix(r.Probe.Path, "/") || strings.ContainsAny(r.Probe.Path, " \r\n") {
				return nil, fmt.Errorf("rule %d (%s): probe path must start with / and have no spaces", i+1, r.Product)
			}
			vre, err := regexp.Compile(r.Probe.Version)
			if err != nil || vre.NumSubexp() < 1 {
				return nil, fmt.Errorf("rule %d (%s): probe version needs one capture group", i+1, r.Product)
			}
			rule.Probe = &Probe{Path: r.Probe.Path, Version: vre}
		}
		out = append(out, rule)
	}
	return out, nil
}

func splitCPE(s string) (part, vendor, product string, ok bool) {
	p := strings.Split(s, ":")
	if len(p) != 3 || (p[0] != "a" && p[0] != "o" && p[0] != "h") || p[1] == "" || p[2] == "" {
		return "", "", "", false
	}
	return p[0], p[1], p[2], true
}

func (r *Rule) text(svc *model.Service) string {
	switch r.In {
	case "body":
		return svc.Body
	case "title":
		return svc.Title
	case "cert":
		if svc.TLS == nil {
			return ""
		}
		return svc.TLS.Subject + "\n" + svc.TLS.Issuer
	case "any":
		s := svc.Banner + "\n" + svc.Body
		if svc.TLS != nil {
			s += "\n" + svc.TLS.Subject + "\n" + svc.TLS.Issuer
		}
		return s
	}
	return svc.Banner
}

func (r *Rule) portOK(p int) bool {
	if len(r.Ports) == 0 {
		return true
	}
	for _, q := range r.Ports {
		if q == p {
			return true
		}
	}
	return false
}

// Identify fills Product, Version, CPE, Confidence, Distro, OS and
// Components on svc from what it showed. It leaves svc unchanged when
// nothing matches.
func Identify(svc *model.Service) {
	if svc.Banner == "" && svc.Body == "" && svc.TLS == nil && len(svc.Facts) == 0 {
		return
	}
	found, comp, ruleOS := runRules(svc, false)
	if len(found) > 0 {
		main := 0
		for i := range found {
			if !comp[i] {
				main = i
				break
			}
		}
		p := found[main]
		svc.Product, svc.Version, svc.CPE, svc.Confidence = p.Product, p.Version, p.CPE, p.Confidence
		svc.Components = nil
		for i, c := range found {
			if i != main {
				svc.Components = append(svc.Components, c)
			}
		}
	}
	// Recog's fingerprints add what Vigil's own rules did not name.
	recogOS := ""
	for _, m := range matchRecog(svc) {
		comps, osName := recogComponents(m)
		mergeComponents(svc, comps)
		if recogOS == "" {
			recogOS = osName
		}
	}
	if svc.Product == "" {
		// Nothing specific: a generic name ("DNS server"), if any.
		if fb, _, fbOS := runRules(svc, true); len(fb) > 0 {
			svc.Product, svc.Version, svc.CPE, svc.Confidence = fb[0].Product, fb[0].Version, fb[0].CPE, fb[0].Confidence
			if ruleOS == "" {
				ruleOS = fbOS
			}
		}
	}
	if svc.Product == "" {
		return
	}
	svc.Distro = Distro(svc.Banner)
	if svc.Product == "OpenSSH" && strings.Contains(svc.Banner, "OpenSSH_for_Windows") {
		// Microsoft's port has its own version line and backports
		// fixes, so upstream CVE ranges only suggest a problem.
		svc.Distro = "Windows"
	}
	// A banner's own OS detail (Ubuntu 22.04, IIS 8.5) beats Recog's, which
	// beats a rule's general one (Windows).
	for _, o := range []string{OSFromBanner(svc.Banner), recogOS, ruleOS} {
		if svc.OS == "" {
			svc.OS = o
		}
	}
}

// runRules runs Vigil's own rules: the specific ones, or only the
// fallback ones.
func runRules(svc *model.Service, fallback bool) (found []model.Component, comp []bool, ruleOS string) {
	index := map[string]int{}
	for _, r := range Rules() {
		if r.Fallback != fallback || !r.portOK(svc.Port) {
			continue
		}
		t := r.text(svc)
		if t == "" {
			continue
		}
		m := r.Pattern.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		var version string
		for _, g := range m[1:] {
			// The first group that matched is the version (alternatives
			// may each have one). Banners are untrusted: a version must
			// look like one.
			if g != "" {
				version = model.SafeVersion(g)
				break
			}
		}
		if r.OS != "" && ruleOS == "" {
			ruleOS = r.OS
		}
		key := r.Part + ":" + r.Vendor + ":" + r.CPEProduct
		cpe := func(v string) string {
			if r.NoCVE {
				return ""
			}
			return buildCPE(r.Part, r.Vendor, r.CPEProduct, v)
		}
		if i, ok := index[key]; ok {
			if found[i].Version == "" && version != "" {
				found[i].Version = version
				found[i].CPE = cpe(version)
			}
			continue
		}
		index[key] = len(found)
		found = append(found, model.Component{Product: r.Product, Version: version,
			CPE: cpe(version), Confidence: r.Confidence})
		comp = append(comp, r.Component)
	}
	return found, comp, ruleOS
}

// ProbeFor returns the version probe of the rule that names product, if
// it has one.
func ProbeFor(product string) (*Probe, Rule, bool) {
	for _, r := range Rules() {
		if r.Probe != nil && r.Product == product {
			return r.Probe, r, true
		}
	}
	return nil, Rule{}, false
}

// SetVersion records a version learned later (by a probe) on the service's
// main product or component named product.
func SetVersion(svc *model.Service, r Rule, version string) {
	version = model.SafeVersion(version)
	if version == "" {
		return
	}
	cpe := ""
	if !r.NoCVE {
		cpe = buildCPE(r.Part, r.Vendor, r.CPEProduct, version)
	}
	if svc.Product == r.Product {
		svc.Version, svc.CPE = version, cpe
		return
	}
	for i := range svc.Components {
		if svc.Components[i].Product == r.Product {
			svc.Components[i].Version, svc.Components[i].CPE = version, cpe
		}
	}
}

// BuildCPE returns a CPE 2.3 application name. OpenSSH-style versions such
// as "8.9p1" are split into version "8.9" and update "p1", as NVD records them.
// An empty version yields a wildcard CPE, which is not precise enough for CVE
// matching and is flagged by callers.
func BuildCPE(vendor, product, version string) string {
	return buildCPE("a", vendor, product, version)
}

func buildCPE(part, vendor, product, version string) string {
	ver, update := "*", "*"
	if version != "" {
		ver = version
		// OpenSSH (8.9p1) and ntpd (4.2.8p15) put the patch level in
		// the CPE update field.
		if i := strings.IndexAny(version, "p"); i > 0 && (vendor == "openbsd" || vendor == "ntp") {
			ver, update = version[:i], version[i:]
		}
	}
	return "cpe:2.3:" + part + ":" + vendor + ":" + product + ":" + escape(ver) + ":" + escape(update) + ":*:*:*:*:*:*"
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
