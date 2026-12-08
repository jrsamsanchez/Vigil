// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package risk ranks findings so the few that matter come first. The order
// matches Signalith's: known exploited (CISA KEV) first, then likely
// exploited (EPSS of 10% or more), then by CVSS.
package risk

import (
	"sort"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// LikelyExploitedEPSS is the EPSS score from which a CVE that is not known
// exploited counts as likely exploited. Signalith uses the same threshold.
const LikelyExploitedEPSS = 0.10

// Score returns a 0..100 risk score. Each tier owns a band so a finding in a
// higher tier always outranks one in a lower tier; CVSS orders within a band.
//
//	known exploited   70..100
//	likely exploited  40..70
//	everything else    0..40
//
// A version_only finding loses a fifth of its score inside its band, since
// the distribution may already have fixed it.
func Score(f model.Finding) float64 {
	cvss := f.CVSS
	if cvss <= 0 {
		cvss = sevToCVSS(f.Severity)
	}
	if f.Confidence == model.ConfidenceVersionOnly {
		cvss *= 0.8
	}
	lo, width := 0.0, 40.0
	switch {
	case f.KEV:
		lo, width = 70, 30
	case f.EPSS >= LikelyExploitedEPSS:
		lo, width = 40, 30
	}
	return round1(lo + width*cvss/10)
}

// Rank scores every finding and sorts them, highest risk first.
func Rank(fs []model.Finding) {
	for i := range fs {
		fs[i].RiskScore = Score(fs[i])
	}
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].RiskScore != fs[j].RiskScore {
			return fs[i].RiskScore > fs[j].RiskScore
		}
		if fs[i].Host != fs[j].Host {
			return fs[i].Host < fs[j].Host
		}
		return fs[i].ID < fs[j].ID
	})
}

func sevToCVSS(s model.Severity) float64 {
	switch s {
	case model.SevCritical:
		return 9.5
	case model.SevHigh:
		return 8
	case model.SevMedium:
		return 5.5
	case model.SevLow:
		return 2.5
	}
	return 0
}

func round1(x float64) float64 { return float64(int(x*10+0.5)) / 10 }
