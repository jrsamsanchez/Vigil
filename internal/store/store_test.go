// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"testing"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
)

func TestFindingLifecycle(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	all := func(model.Finding) bool { return true }
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	a := model.Finding{ID: "192.0.2.1:22:CVE-1", IP: "192.0.2.1", Port: 22, RiskScore: 50, FirstSeen: t0}
	b := model.Finding{ID: "192.0.2.1:80:x", IP: "192.0.2.1", Port: 80, RiskScore: 10, FirstSeen: t0}
	if err := s.SaveResult("s1", &model.ScanResult{FinishedAt: t0, Findings: []model.Finding{a, b}}, all); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFindingState(b.ID, StateAccepted, "lab only", "me"); err != nil {
		t.Fatal(err)
	}
	// Second scan finds neither: a is fixed, b stays accepted.
	t1 := t0.Add(24 * time.Hour)
	if err := s.SaveResult("s2", &model.ScanResult{FinishedAt: t1}, all); err != nil {
		t.Fatal(err)
	}
	if f := s.Findings(StateFixed); len(f) != 1 || f[0].ID != a.ID || !f[0].FixedAt.Equal(t1) {
		t.Fatalf("fixed: %+v", f)
	}
	if f := s.Findings(StateAccepted); len(f) != 1 || f[0].Note != "lab only" {
		t.Fatalf("accepted: %+v", f)
	}
	// Third scan finds a again: reopened, first seen kept.
	a2 := a
	a2.FirstSeen = t1.Add(time.Hour)
	if err := s.SaveResult("s3", &model.ScanResult{FinishedAt: t1.Add(time.Hour), Findings: []model.Finding{a2}}, all); err != nil {
		t.Fatal(err)
	}
	f := s.Findings(StateOpen)
	if len(f) != 1 || !f[0].FirstSeen.Equal(t0) || !f[0].FixedAt.IsZero() {
		t.Fatalf("reopened: %+v", f)
	}
	// A scan that did not cover it leaves it open.
	if err := s.SaveResult("s4", &model.ScanResult{FinishedAt: t1.Add(2 * time.Hour)}, func(model.Finding) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if len(s.Findings(StateOpen)) != 1 {
		t.Fatal("a finding the scan did not cover was closed")
	}
	// State survives a restart.
	s2, err := Open(s.Dir())
	if err != nil || len(s2.Findings("")) != 2 {
		t.Fatalf("reload: %v %d", err, len(s2.Findings("")))
	}
	if err := s.SetFindingState(a.ID, StateFixed, "", "me"); err == nil {
		t.Fatal("people may not mark a finding fixed by hand; a scan does")
	}
}

func TestRunningScanFailsAfterRestart(t *testing.T) {
	s, _ := Open(t.TempDir())
	_ = s.AddScan(&Scan{ID: "x", Status: ScanRunning, Created: time.Now()})
	s2, err := Open(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if sc, _ := s2.Scan("x"); sc.Status != ScanFailed || sc.Error == "" {
		t.Fatalf("got %+v", sc)
	}
}
