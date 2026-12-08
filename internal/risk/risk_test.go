// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package risk

import (
	"testing"

	"github.com/jrsamsanchez/vigil/internal/model"
)

func TestRankOrderMatchesSignalith(t *testing.T) {
	fs := []model.Finding{
		{ID: "plain-critical", CVSS: 9.8},
		{ID: "likely-medium", CVSS: 5.0, EPSS: 0.2},
		{ID: "kev-low", CVSS: 3.1, KEV: true},
		{ID: "kev-high", CVSS: 8.1, KEV: true},
		{ID: "info", Severity: model.SevInfo},
	}
	Rank(fs)
	want := []string{"kev-high", "kev-low", "likely-medium", "plain-critical", "info"}
	for i, w := range want {
		if fs[i].ID != w {
			t.Fatalf("position %d: got %s, want %s (all: %+v)", i, fs[i].ID, w, fs)
		}
	}
}

func TestVersionOnlyRanksLower(t *testing.T) {
	a := Score(model.Finding{CVSS: 9.8, Confidence: model.ConfidenceVersion})
	b := Score(model.Finding{CVSS: 9.8, Confidence: model.ConfidenceVersionOnly})
	if b >= a {
		t.Fatalf("version_only %.1f not below version %.1f", b, a)
	}
	if s := Score(model.Finding{CVSS: 10, KEV: true}); s != 100 {
		t.Fatalf("max score %.1f, want 100", s)
	}
}
