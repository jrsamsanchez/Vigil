// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package model defines the core data types shared by every engine.
// All detection engines emit Services and Findings in these shapes so the
// management layer can treat them uniformly.
package model

import "time"

// Service is an open port with whatever we learned about what runs on it.
type Service struct {
	Host       string   `json:"host"` // name the operator gave, or the address
	IP         string   `json:"ip"`
	Port       int      `json:"port"`
	Protocol   string   `json:"protocol"` // "tcp"
	Banner     string   `json:"banner,omitempty"`
	TLS        *TLSInfo `json:"tls,omitempty"`
	Product    string   `json:"product,omitempty"`
	Version    string   `json:"version,omitempty"`
	CPE        string   `json:"cpe,omitempty"`
	Confidence float64  `json:"confidence,omitempty"` // 0..1 confidence in Product/Version
	// Distro names the Linux distribution when the banner shows a
	// distribution build (such as "Ubuntu"), whose version may carry
	// backported fixes.
	Distro string `json:"distro,omitempty"`
}

// TLSInfo summarizes the certificate a TLS service presented.
type TLSInfo struct {
	Version  string    `json:"version"`
	Subject  string    `json:"subject"`
	Issuer   string    `json:"issuer"`
	NotAfter time.Time `json:"not_after"`
	DNSNames []string  `json:"dns_names,omitempty"`
}

// Severity buckets follow CVSS v3 qualitative ratings.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

// Finding is one vulnerability or misconfiguration on one service.
type Finding struct {
	ID          string    `json:"id"` // stable: host:port:rule
	Host        string    `json:"host"`
	IP          string    `json:"ip,omitempty"`
	Port        int       `json:"port"`
	Title       string    `json:"title"`
	CVE         string    `json:"cve,omitempty"`
	Severity    Severity  `json:"severity"`
	CVSS        float64   `json:"cvss,omitempty"`
	EPSS        float64   `json:"epss,omitempty"` // probability of exploitation in 30 days
	EPSSPctl    float64   `json:"epss_percentile,omitempty"`
	KEV         bool      `json:"kev"` // listed in CISA Known Exploited Vulnerabilities
	Ransomware  bool      `json:"known_ransomware,omitempty"`
	KEVDue      string    `json:"kev_due,omitempty"`
	Confidence  string    `json:"confidence"` // see the Confidence constants
	Product     string    `json:"product,omitempty"`
	Version     string    `json:"product_version,omitempty"`
	CPE         string    `json:"cpe,omitempty"`
	RiskScore   float64   `json:"risk_score"` // 0..100, see internal/risk
	Evidence    string    `json:"evidence,omitempty"`
	Remediation string    `json:"remediation,omitempty"`
	Source      string    `json:"source"` // engine that produced it
	FirstSeen   time.Time `json:"first_seen"`
}

// How sure a finding is. The names match Signalith's vuln_confidence values
// where they overlap.
const (
	// ConfidenceVersion: the version a service reported is affected.
	ConfidenceVersion = "version"
	// ConfidenceVersionOnly: the version looks affected, but the banner names a
	// distribution build that may carry a backported fix.
	ConfidenceVersionOnly = "version_only"
	// ConfidencePackage: an installed package is older than the fixed version.
	ConfidencePackage = "package"
	// ConfidenceConfirmed: a safe probe observed the weakness directly.
	ConfidenceConfirmed = "confirmed"
)

// ScanResult is the output of a single scan run.
type ScanResult struct {
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Targets    []string  `json:"targets"`
	Services   []Service `json:"services"`
	Findings   []Finding `json:"findings"`
	// Ports lists the ports scanned, and Passive is true when checks that
	// send requests were skipped.
	Ports   []int `json:"ports,omitempty"`
	Passive bool  `json:"passive,omitempty"`
	// CVEChecked is true when every CVE lookup succeeded, so a CVE missing
	// from this scan really is gone.
	CVEChecked bool `json:"cve_checked"`
	// Inventories are what credentialed scans read from hosts, and
	// Settled lists the addresses whose package data could be matched (so
	// their package findings are complete).
	Inventories []*Inventory `json:"inventories,omitempty"`
	Settled     []string     `json:"settled,omitempty"`
	Warnings    []string     `json:"warnings,omitempty"`
}

// SeverityFromCVSS maps a CVSS v3 base score to a qualitative severity.
func SeverityFromCVSS(score float64) Severity {
	switch {
	case score >= 9.0:
		return SevCritical
	case score >= 7.0:
		return SevHigh
	case score >= 4.0:
		return SevMedium
	case score > 0:
		return SevLow
	default:
		return SevInfo
	}
}

// Merge joins the results of the parts of one scan, in the order given:
// services, findings, inventories and warnings are put together, the scan
// started when the first part started and finished when the last one did.
// CVEChecked holds only if it held for every part.
func Merge(parts []*ScanResult) *ScanResult {
	out := &ScanResult{CVEChecked: len(parts) > 0}
	ports := map[int]bool{}
	for _, p := range parts {
		if p == nil {
			continue
		}
		if out.StartedAt.IsZero() || (!p.StartedAt.IsZero() && p.StartedAt.Before(out.StartedAt)) {
			out.StartedAt = p.StartedAt
		}
		if p.FinishedAt.After(out.FinishedAt) {
			out.FinishedAt = p.FinishedAt
		}
		out.Targets = append(out.Targets, p.Targets...)
		out.Services = append(out.Services, p.Services...)
		out.Findings = append(out.Findings, p.Findings...)
		out.Inventories = append(out.Inventories, p.Inventories...)
		out.Settled = append(out.Settled, p.Settled...)
		out.Warnings = append(out.Warnings, p.Warnings...)
		out.Passive = out.Passive || p.Passive
		out.CVEChecked = out.CVEChecked && p.CVEChecked
		for _, port := range p.Ports {
			if !ports[port] {
				ports[port] = true
				out.Ports = append(out.Ports, port)
			}
		}
	}
	return out
}
