// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package scan runs a whole scan: check the targets against the scope,
// find open ports, identify software, run the safe checks, match versions
// to CVEs and rank what was found.
package scan

import (
	"context"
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
	res := &model.ScanResult{StartedAt: time.Now().UTC(), Targets: o.Targets, Ports: o.Discovery.Ports, Passive: o.PassiveOnly}

	targets, err := o.Scope.Expand(ctx, nil, o.Targets)
	if err != nil {
		return nil, err
	}
	targets, err = skip(targets, o.Skip)
	if err != nil {
		return nil, err
	}
	log.Info("scanning", "hosts", len(targets), "ports", len(o.Discovery.Ports))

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
	res.Findings = checks.Run(ctx, svcs, o.PassiveOnly, checks.Env{Dial: o.Discovery.Pace.DialContext})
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

// matchCVEs looks each product up once and matches every service's
// version against the CVEs' version ranges.
func matchCVEs(ctx context.Context, local Local, nvd *intel.NVD, cache *intel.Cache, svcs []model.Service, now time.Time) ([]model.Finding, error) {
	byProduct := map[string][]intel.CVE{}
	var firstErr error
	var out []model.Finding
	for _, s := range svcs {
		if s.CPE == "" || !fingerprint.HasVersion(s.CPE) {
			continue
		}
		c, ok := intel.ParseCPE(s.CPE)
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
				Title:      cve.ID + " in " + s.Product + " " + s.Version,
				CVE:        cve.ID,
				CVSS:       cve.CVSS,
				Severity:   model.SeverityFromCVSS(cve.CVSS),
				KEV:        cve.KEVAdded != "",
				Confidence: model.ConfidenceVersion,
				Product:    s.Product,
				Version:    s.Version,
				CPE:        s.CPE,
				Evidence:   "version from banner: " + firstLine(s.Banner),
				Source:     "vigil-cve",
				FirstSeen:  now,
			}
			if cve.Description != "" {
				f.Remediation = "Upgrade " + s.Product + " to a version the vendor lists as fixed. " + cve.Description
			}
			if s.Distro != "" {
				f.Confidence = model.ConfidenceVersionOnly
			}
			out = append(out, f)
		}
	}
	return out, firstErr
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
