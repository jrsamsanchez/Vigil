// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package scan runs a whole scan: check the targets against the scope,
// find open ports, identify software, run the safe checks, match versions
// to CVEs and rank what was found.
package scan

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/jrsamsanchez/vigil/internal/checks"
	"github.com/jrsamsanchez/vigil/internal/discovery"
	"github.com/jrsamsanchez/vigil/internal/fingerprint"
	"github.com/jrsamsanchez/vigil/internal/intel"
	"github.com/jrsamsanchez/vigil/internal/model"
	"github.com/jrsamsanchez/vigil/internal/risk"
	"github.com/jrsamsanchez/vigil/internal/scope"
)

// Options configures a scan.
type Options struct {
	Targets     []string
	Skip        []string // addresses or networks never to scan
	Scope       *scope.Allowlist
	Discovery   discovery.Options
	PassiveOnly bool // skip checks that send requests beyond discovery

	// Local is the local vulnerability database. When set, CVE, KEV and
	// EPSS answers come from it; a product it has not synced yet falls
	// back to NVD (when set).
	Local Local
	// Intel; a nil NVD (and no Local) turns CVE lookups off.
	NVD      *intel.NVD
	Cache    *intel.Cache
	KEVURL   string // "" for CISA's; "off" to skip
	EPSSURL  string // "" for FIRST's; "off" to skip
	HTTP     *http.Client
	Log      *slog.Logger
	Progress func(done, total int)
}

// Local is the part of the local vulnerability database a scan uses
// (vulndb.Querier has it).
type Local interface {
	ProductCVEs(ctx context.Context, part, vendor, product string) ([]intel.CVE, error)
	KEV(cve string) (intel.KEVEntry, bool)
	EPSS(cve string) (intel.EPSSScore, bool)
	// PackageVulns matches distribution packages; scans use it for the
	// package version Debian and Ubuntu write into SSH banners.
	PackageVulns(ctx context.Context, inv *model.Inventory) ([]model.PackageVuln, error)
}

// Run performs the scan: Collect, then Analyze. Lookups that fail are
// logged and the scan carries on with what it has, as Signalith does.
func Run(ctx context.Context, o Options) (*model.ScanResult, error) {
	res, err := Collect(ctx, o)
	if err != nil {
		return nil, err
	}
	Analyze(ctx, o, res)
	return res, nil
}

// Collect is the part of a scan that touches the network: check the
// targets against the scope, find open ports, identify the software and
// run the safe checks. It needs nothing from the internet, so a scanner
// inside a network zone runs it and its server does the rest (Analyze).
func Collect(ctx context.Context, o Options) (*model.ScanResult, error) {
	if o.Scope == nil {
		return nil, errors.New("no scope allowlist: declare what you are authorized to scan")
	}
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	res := &model.ScanResult{StartedAt: time.Now().UTC(), Targets: o.Targets, Ports: o.Discovery.Ports,
		UDPPorts: o.Discovery.UDPPorts, Passive: o.PassiveOnly}

	targets, err := o.Scope.Expand(ctx, nil, o.Targets)
	if err != nil {
		return nil, err
	}
	targets, err = skip(targets, o.Skip)
	if err != nil {
		return nil, err
	}
	log.Info("scanning", "hosts", len(targets), "ports", len(o.Discovery.Ports), "udp_ports", len(o.Discovery.UDPPorts))

	// One pacer for the whole scan, so TLS handshakes and active checks
	// count against the same rate limit as port probes.
	if o.Discovery.Pace == nil {
		o.Discovery.Pace = discovery.NewPacer(o.Discovery)
	}
	svcs, err := discovery.Scan(ctx, targets, o.Discovery, o.Progress)
	if err != nil {
		return nil, err
	}
	for i := range svcs {
		fingerprint.Identify(&svcs[i])
	}
	env := checks.Env{Dial: o.Discovery.Pace.DialContext, Now: res.StartedAt}
	if !o.PassiveOnly {
		probeVersions(ctx, svcs, env)
	}
	res.Findings = checks.Run(ctx, svcs, o.PassiveOnly, env)
	// The operating systems hosts revealed, and those past end of
	// support, need no internet either.
	hosts, osFindings := hostOS(svcs, res.StartedAt)
	res.Hosts = hosts
	res.Findings = append(res.Findings, osFindings...)
	sort.Slice(svcs, func(i, j int) bool {
		if svcs[i].Host != svcs[j].Host {
			return svcs[i].Host < svcs[j].Host
		}
		return svcs[i].Port < svcs[j].Port
	})
	res.Services = svcs
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// Analyze matches the software Collect identified to CVEs, adds KEV and
// EPSS data and ranks the findings. It sends nothing to the scanned
// hosts. CVEChecked is set when every lookup succeeded.
func Analyze(ctx context.Context, o Options, res *model.ScanResult) {
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	httpc := o.HTTP
	if httpc == nil {
		httpc = &http.Client{Timeout: 2 * time.Minute}
	}
	// A check can identify software (Redis INFO), so match CVEs after it.
	if o.NVD != nil || o.Local != nil {
		cveFindings, err := matchCVEs(ctx, o.Local, o.NVD, o.Cache, res.Services, res.StartedAt)
		if err != nil {
			log.Warn("CVE lookups failed; the results list hosts, ports and software without CVEs", "err", err)
			res.Warnings = append(res.Warnings, "Some CVE lookups failed, so CVEs may be missing: "+err.Error())
		} else {
			res.CVEChecked = true
		}
		res.Findings = append(res.Findings, cveFindings...)
	}
	res.Findings = dedupe(res.Findings)
	res.Warnings = append(res.Warnings, Enrich(ctx, log, httpc, o, res.Findings)...)
	risk.Rank(res.Findings)
}

func skip(ts []scope.Target, skips []string) ([]scope.Target, error) {
	if len(skips) == 0 {
		return ts, nil
	}
	sk, err := scope.New(skips, nil)
	if err != nil {
		return nil, fmt.Errorf("addresses to skip: %w", err)
	}
	out := ts[:0]
	for _, t := range ts {
		if !sk.AllowsIP(t.Addr) {
			out = append(out, t)
		}
	}
	return out, nil
}

// software is one product on a service that CVEs are matched against.
type software struct {
	product, version, cpe string
}

func softwareOf(s model.Service) []software {
	out := []software{{s.Product, s.Version, s.CPE}}
	for _, c := range s.Components {
		out = append(out, software{c.Product, c.Version, c.CPE})
	}
	return out
}

// matchCVEs looks each product up once and matches every service's
// version against the CVEs' version ranges. The main product and every
// component (OpenSSL, PHP behind Apache) are matched.
func matchCVEs(ctx context.Context, local Local, nvd *intel.NVD, cache *intel.Cache, svcs []model.Service, now time.Time) ([]model.Finding, error) {
	byProduct := map[string][]intel.CVE{}
	var firstErr error
	var out []model.Finding
	for _, s := range svcs {
		pkgDone := false
		if local != nil {
			var fs []model.Finding
			fs, pkgDone = matchSSHPackage(ctx, local, s, now)
			out = append(out, fs...)
		}
		for i, sw := range softwareOf(s) {
			if i == 0 && pkgDone {
				// The distribution's advisories answered for the
				// package: upstream ranges would only add noise.
				continue
			}
			if sw.cpe == "" || !fingerprint.HasVersion(sw.cpe) {
				continue
			}
			c, ok := intel.ParseCPE(sw.cpe)
			if !ok {
				continue
			}
			key := c.Key()
			cves, seen := byProduct[key]
			if !seen && local != nil {
				var err error
				if cves, err = local.ProductCVEs(ctx, c.Part, c.Vendor, c.Product); err == nil {
					byProduct[key], seen = cves, true
				} else if nvd == nil {
					if firstErr == nil {
						firstErr = err
					}
					byProduct[key], seen = nil, true
				}
			}
			if !seen {
				if cache == nil || !cache.Get("nvd-product:"+key, 24*time.Hour, &cves) {
					var err error
					cves, err = nvd.Product(ctx, c.Part, c.Vendor, c.Product)
					if err != nil {
						if firstErr == nil {
							firstErr = err
						}
						// Fall back to a stale answer from the last 30 days.
						if cache == nil || !cache.Get("nvd-product:"+key, 30*24*time.Hour, &cves) {
							cves = nil
						}
					} else if cache != nil {
						_ = cache.Put("nvd-product:"+key, cves)
					}
				}
				byProduct[key] = cves
			}
			version := c.FullVersion()
			for _, cve := range cves {
				if !cve.Applies(version) {
					continue
				}
				f := model.Finding{
					ID:         fmt.Sprintf("%s:%d:%s", s.Host, s.Port, cve.ID),
					Host:       s.Host,
					IP:         s.IP,
					Port:       s.Port,
					Title:      cve.ID + " in " + sw.product + " " + sw.version,
					CVE:        cve.ID,
					CVSS:       cve.CVSS,
					Severity:   model.SeverityFromCVSS(cve.CVSS),
					KEV:        cve.KEVAdded != "",
					Confidence: model.ConfidenceVersion,
					Product:    sw.product,
					Version:    sw.version,
					CPE:        sw.cpe,
					Evidence:   "version from banner: " + firstLine(s.Banner),
					Source:     "vigil-cve",
					FirstSeen:  now,
				}
				if s.Protocol == "udp" {
					f.Protocol = "udp"
				}
				if i > 0 {
					f.Evidence = sw.product + " " + sw.version + " named by the service; " + f.Evidence
				}
				if cve.Description != "" {
					f.Remediation = "Upgrade " + sw.product + " to a version the vendor lists as fixed. " + cve.Description
				}
				if s.Distro != "" {
					f.Confidence = model.ConfidenceVersionOnly
				}
				out = append(out, f)
			}
		}
	}
	return out, firstErr
}

// matchSSHPackage matches the package version Debian and Ubuntu write into
// OpenSSH banners against the distribution's own advisories, which know
// about backported fixes: no login needed, and no "version only" guesses.
// done is false when the banner names no package or the release's
// advisories have not been synced, so upstream matching should run.
func matchSSHPackage(ctx context.Context, local Local, s model.Service, now time.Time) (out []model.Finding, done bool) {
	if s.Product != "OpenSSH" {
		return nil, false
	}
	distro, release, pkg, ok := fingerprint.SSHPackage(s.Banner)
	if !ok {
		return nil, false
	}
	inv := &model.Inventory{Host: s.Host, IP: s.IP, OS: "linux", DistroID: distro, VersionID: release,
		Packages: []model.Package{{Name: "openssh-server", Source: "openssh", Version: pkg, Format: "deb"}}}
	vulns, err := local.PackageVulns(ctx, inv)
	if err != nil {
		return nil, false
	}
	for _, v := range vulns {
		f := model.Finding{
			ID:         fmt.Sprintf("%s:%d:%s", s.Host, s.Port, v.CVE),
			Host:       s.Host,
			IP:         s.IP,
			Port:       s.Port,
			Title:      v.CVE + " in OpenSSH (" + inv.DistroID + " " + release + " package " + pkg + ")",
			CVE:        v.CVE,
			CVSS:       v.CVSS,
			Severity:   packageSeverity(v),
			Confidence: model.ConfidencePackage,
			Product:    "OpenSSH",
			Version:    pkg,
			CPE:        s.CPE,
			Evidence:   "package version from the SSH banner: " + firstLine(s.Banner),
			Source:     "vigil-cve",
			FirstSeen:  now,
		}
		f.Remediation = "Update openssh-server to " + v.Fixed + " or later"
		if v.Advisory != "" {
			f.Remediation += " (" + v.Advisory + ")"
		}
		f.Remediation += "."
		if v.Summary != "" {
			f.Remediation += " " + v.Summary
		}
		out = append(out, f)
	}
	return out, true
}

func packageSeverity(v model.PackageVuln) model.Severity {
	if v.CVSS > 0 {
		return model.SeverityFromCVSS(v.CVSS)
	}
	switch strings.ToLower(v.Severity) {
	case "critical":
		return model.SevCritical
	case "important", "high":
		return model.SevHigh
	case "low", "negligible":
		return model.SevLow
	}
	return model.SevMedium
}

// probeVersions asks web applications that showed no version for it, with
// the one read-only GET their fingerprint names (Grafana's /api/health),
// and reads each web service's favicon, which Recog knows for hundreds of
// applications and devices.
func probeVersions(ctx context.Context, svcs []model.Service, env checks.Env) {
	for i := range svcs {
		s := &svcs[i]
		if !strings.HasPrefix(s.Banner, "HTTP/") {
			continue
		}
		if status, body, err := checks.HTTPGet(ctx, s, env, "/favicon.ico"); err == nil && status == 200 && len(body) > 0 {
			sum := md5.Sum([]byte(body)) //nolint:gosec // Recog names favicons by MD5
			fingerprint.AddFavicon(s, hex.EncodeToString(sum[:]))
		}
		for _, sw := range softwareOf(*s) {
			if sw.version != "" || sw.product == "" {
				continue
			}
			p, rule, ok := fingerprint.ProbeFor(sw.product)
			if !ok || ctx.Err() != nil {
				continue
			}
			status, body, err := checks.HTTPGet(ctx, s, env, p.Path)
			if err != nil || status != 200 {
				continue
			}
			if m := p.Version.FindStringSubmatch(body); m != nil {
				fingerprint.SetVersion(s, rule, m[1])
			}
		}
	}
}

// hostOS names each host's operating system from what its services
// revealed, best source first, and reports those past end of support.
func hostOS(svcs []model.Service, now time.Time) ([]model.HostInfo, []model.Finding) {
	type pick struct {
		info  model.HostInfo
		rank  int
		build string
		svc   model.Service
	}
	best := map[string]*pick{}
	var order []string
	for _, s := range svcs {
		if s.OS == "" {
			continue
		}
		rank, src := 1, "banner"
		build := s.Fact("windows.build")
		switch {
		case build != "":
			rank, src = 4, "smb"
		case s.Product == "OpenSSH" && (strings.HasPrefix(s.OS, "Ubuntu ") || strings.HasPrefix(s.OS, "Debian ")):
			rank, src = 3, "ssh banner"
		case strings.Contains(s.OS, " "):
			rank = 2
		}
		p, ok := best[s.IP]
		if !ok {
			order = append(order, s.IP)
		}
		if !ok || rank > p.rank {
			best[s.IP] = &pick{info: model.HostInfo{Host: s.Host, IP: s.IP, OS: s.OS, OSSource: src}, rank: rank, build: build, svc: s}
		}
	}
	var hosts []model.HostInfo
	var fs []model.Finding
	for _, ip := range order {
		p := best[ip]
		hosts = append(hosts, p.info)
		f, ok := checks.OSEndOfLife(p.info.OS, p.build, now)
		if !ok {
			continue
		}
		f.ID = fmt.Sprintf("%s:%d:%s", p.svc.Host, p.svc.Port, f.ID)
		f.Host, f.IP, f.Port = p.svc.Host, p.svc.IP, p.svc.Port
		if p.svc.Protocol == "udp" {
			f.Protocol = "udp"
		}
		f.Source = "vigil-check"
		f.FirstSeen = now
		f.Evidence += " (learned from " + p.info.OSSource + ")"
		fs = append(fs, f)
	}
	return hosts, fs
}

// dedupe keeps the first finding of each ID: a CVE can be found through
// two names of one product (Confluence Server and Data Center).
func dedupe(fs []model.Finding) []model.Finding {
	seen := map[string]bool{}
	out := fs[:0]
	for _, f := range fs {
		if seen[f.ID] {
			continue
		}
		seen[f.ID] = true
		out = append(out, f)
	}
	return out
}

// Enrich adds CISA KEV and FIRST EPSS data to CVE findings, from the
// local database when it has them, else from the feeds.
func Enrich(ctx context.Context, log *slog.Logger, httpc *http.Client, o Options, fs []model.Finding) (warnings []string) {
	var cves []string
	seen := map[string]bool{}
	for _, f := range fs {
		if f.CVE != "" && !seen[f.CVE] {
			seen[f.CVE] = true
			cves = append(cves, f.CVE)
		}
	}
	if len(cves) == 0 {
		return nil
	}
	if o.Local != nil {
		for i := range fs {
			if fs[i].CVE == "" {
				continue
			}
			if e, ok := o.Local.KEV(fs[i].CVE); ok {
				fs[i].KEV = true
				fs[i].Ransomware = strings.EqualFold(e.KnownRansomware, "Known")
				fs[i].KEVDue = e.DueDate
			}
			if s, ok := o.Local.EPSS(fs[i].CVE); ok {
				fs[i].EPSS, fs[i].EPSSPctl = s.EPSS, s.Percentile
			}
		}
		return nil
	}
	if o.KEVURL != "off" {
		kev, err := intel.LoadKEV(ctx, httpc, o.Cache, o.KEVURL)
		if err != nil {
			log.Warn("could not load the CISA known exploited catalog", "err", err)
			warnings = append(warnings, "Could not load CISA's known exploited catalog: "+err.Error())
		}
		for i := range fs {
			if e, ok := kev[fs[i].CVE]; ok {
				fs[i].KEV = true
				fs[i].Ransomware = strings.EqualFold(e.KnownRansomware, "Known")
				fs[i].KEVDue = e.DueDate
			}
		}
	}
	if o.EPSSURL != "off" {
		scores, err := intel.LoadEPSS(ctx, httpc, o.Cache, o.EPSSURL, cves)
		if err != nil {
			log.Warn("could not load EPSS scores", "err", err)
			warnings = append(warnings, "Could not load EPSS scores: "+err.Error())
		}
		for i := range fs {
			if s, ok := scores[fs[i].CVE]; ok {
				fs[i].EPSS, fs[i].EPSSPctl = s.EPSS, s.Percentile
			}
		}
	}
	return warnings
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
