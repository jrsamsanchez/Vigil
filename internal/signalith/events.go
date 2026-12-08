// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package signalith turns Vigil results into events in Signalith's
// Vulnerabilities data model and sends them to a Signalith server over its
// Splunk HEC-compatible intake.
//
// Field names and values follow Signalith's internal/vulnscan/events.go and
// the Vulnerabilities data model, so searches, dashboards and detections
// written for Signalith's own scans work on Vigil's results too.
package signalith

import (
	"strconv"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// Sourcetype marks Vigil events in Signalith.
const Sourcetype = "vigil:scan"

// VendorProduct names Vigil in the vendor_product field.
const VendorProduct = "Vigil scan"

// Source is the vuln_source value of Vigil's findings.
const Source = "vigil"

// Event is one HEC event.
type Event struct {
	Time       float64        `json:"time"`
	Host       string         `json:"host,omitempty"`
	Source     string         `json:"source"`
	Sourcetype string         `json:"sourcetype"`
	Event      map[string]any `json:"event"`
}

// Events builds one open_port event per service and one vulnerability event
// per finding. scanner names the machine that ran the scan; scanID and
// network identify the scan, as Signalith's scan_id and scan_network do.
func Events(r *model.ScanResult, scanner, scanID, network string) []Event {
	at := r.FinishedAt
	if at.IsZero() {
		at = time.Now()
	}
	ts := float64(at.UnixMilli()) / 1000
	svcByKey := map[string]model.Service{}
	var out []Event
	for _, s := range r.Services {
		svcByKey[s.Host+":"+strconv.Itoa(s.Port)] = s
		f := base(scanner, scanID, network, s.Host, s.IP, s.Port)
		f["transport"] = s.Protocol
		addProduct(f, s.Product, s.Version, s.CPE)
		f["category"] = "open_port"
		f["severity"] = "informational"
		f["signature_id"] = s.Protocol + "/" + strconv.Itoa(s.Port)
		f["signature"] = openPortSignature(s)
		out = append(out, Event{Time: ts, Host: model.Printable(scanner), Source: "vigil", Sourcetype: Sourcetype, Event: printable(f)})
	}
	for _, fd := range r.Findings {
		f := base(scanner, scanID, network, fd.Host, fd.IP, fd.Port)
		if s, ok := svcByKey[fd.Host+":"+strconv.Itoa(fd.Port)]; ok {
			f["transport"] = s.Protocol
			addProduct(f, s.Product, s.Version, s.CPE)
		}
		addProduct(f, fd.Product, fd.Version, fd.CPE)
		f["category"] = "vulnerability"
		f["signature_id"] = fd.ID
		f["signature"] = fd.Title
		f["severity"] = string(fd.Severity)
		if fd.CVSS > 0 {
			f["cvss"] = fd.CVSS
		}
		f["known_exploited"] = strconv.FormatBool(fd.KEV)
		if fd.KEV {
			f["known_ransomware"] = strconv.FormatBool(fd.Ransomware)
			if fd.KEVDue != "" {
				f["kev_due"] = fd.KEVDue
			}
		}
		if fd.EPSS > 0 {
			f["epss"] = fd.EPSS
			f["epss_percentile"] = fd.EPSSPctl
		}
		if fd.CVE != "" {
			f["cve"] = fd.CVE
			f["url"] = "https://nvd.nist.gov/vuln/detail/" + fd.CVE
		}
		if fd.Confidence == model.ConfidenceVersionOnly || fd.Confidence == model.ConfidencePackage {
			f["vuln_confidence"] = fd.Confidence
		}
		if s, ok := svcByKey[fd.Host+":"+strconv.Itoa(fd.Port)]; ok && s.Distro != "" && fd.Confidence == model.ConfidenceVersionOnly {
			f["vuln_distro"] = s.Distro
		}
		f["vuln_source"] = Source
		f["risk_score"] = fd.RiskScore
		if fd.Remediation != "" {
			f["solution"] = truncate(fd.Remediation, 500)
		}
		if fd.Evidence != "" {
			f["evidence"] = truncate(fd.Evidence, 500)
		}
		out = append(out, Event{Time: ts, Host: model.Printable(scanner), Source: "vigil", Sourcetype: Sourcetype, Event: printable(f)})
	}
	return out
}

// printable strips control characters from every text field: banners,
// versions and titles come from scanned hosts and must not carry escape
// sequences or forged lines into Signalith.
func printable(f map[string]any) map[string]any {
	for k, v := range f {
		if s, ok := v.(string); ok {
			f[k] = model.Printable(s)
		}
	}
	return f
}

func base(scanner, scanID, network, host, ip string, port int) map[string]any {
	f := map[string]any{
		"vendor_product": VendorProduct,
		"dest":           host,
		"scanner":        scanner,
	}
	if ip != "" {
		f["dest_ip"] = ip
	}
	if port > 0 {
		f["dest_port"] = port
	}
	if scanID != "" {
		f["scan_id"] = scanID
	}
	if network != "" {
		f["scan_network"] = network
	}
	return f
}

func addProduct(f map[string]any, product, version, cpe string) {
	if product != "" {
		f["product"] = product
	}
	if version != "" {
		f["product_version"] = version
	}
	if cpe != "" {
		f["cpe"] = cpe
	}
}

func openPortSignature(s model.Service) string {
	sig := "Open port " + s.Protocol + "/" + strconv.Itoa(s.Port)
	if s.Product != "" {
		sig += ": " + s.Product
		if s.Version != "" {
			sig += " " + s.Version
		}
	}
	return sig
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
