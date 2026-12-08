// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package report writes scan results for people (a text table) and for
// programs (JSON).
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/jrsamsanchez/vigil/internal/model"
	"github.com/jrsamsanchez/vigil/internal/risk"
)

// JSON writes the whole result.
func JSON(w io.Writer, r *model.ScanResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// Text writes a summary, the open services and the findings, riskiest first.
func Text(w io.Writer, r *model.ScanResult) error {
	hosts := map[string]bool{}
	for _, s := range r.Services {
		hosts[s.Host] = true
	}
	var kev, likely int
	for _, f := range r.Findings {
		switch {
		case f.KEV:
			kev++
		case f.EPSS >= risk.LikelyExploitedEPSS:
			likely++
		}
	}
	fmt.Fprintf(w, "Scanned %d target(s) in %s: %d host(s) with open ports, %d open port(s), %d finding(s) (%d known exploited, %d likely exploited).\n\n",
		len(r.Targets), r.FinishedAt.Sub(r.StartedAt).Round(100_000_000), len(hosts), len(r.Services), len(r.Findings), kev, likely)

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tPORT\tSOFTWARE\tTLS")
	for _, s := range r.Services {
		sw := strings.TrimSpace(s.Product + " " + s.Version)
		if s.Distro != "" {
			sw += " (" + s.Distro + ")"
		}
		if sw == "" {
			sw = "-"
		}
		tlsv := "-"
		if s.TLS != nil {
			tlsv = s.TLS.Version
		}
		fmt.Fprintf(tw, "%s\t%d/%s\t%s\t%s\n", p(s.Host), s.Port, p(s.Protocol), p(sw), p(tlsv))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(r.Findings) == 0 {
		_, err := fmt.Fprintln(w, "\nNo findings.")
		return err
	}
	fmt.Fprintln(w)
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "RISK\tSEVERITY\tHOST:PORT\tFINDING\tEXPLOITED\tCONFIDENCE")
	for _, f := range r.Findings {
		exp := "-"
		switch {
		case f.KEV && f.Ransomware:
			exp = "known (ransomware)"
		case f.KEV:
			exp = "known"
		case f.EPSS >= risk.LikelyExploitedEPSS:
			exp = "likely (EPSS " + strconv.FormatFloat(f.EPSS*100, 'f', 0, 64) + "%)"
		}
		fmt.Fprintf(tw, "%.1f\t%s\t%s:%d\t%s\t%s\t%s\n", f.RiskScore, p(string(f.Severity)), p(f.Host), f.Port, p(f.Title), exp, p(string(f.Confidence)))
	}
	return tw.Flush()
}

// p makes text from scanned hosts safe to print in a terminal.
var p = model.Printable
