// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package store keeps Vigil's state in a data folder as JSON files: the
// scope, the scans and their results, and the state of every finding.
// Every write replaces its file whole (write to a temporary file, then
// rename), so a crash never leaves half a file.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// MaxScans is how many scans are kept; older ones and their results are removed.
const MaxScans = 200

// Scan states.
const (
	ScanQueued   = "queued"
	ScanRunning  = "running"
	ScanDone     = "done"
	ScanFailed   = "failed"
	ScanStopped  = "stopped"
	ScanStopping = "stopping"
)

// ScanRequest is what someone asked to scan.
type ScanRequest struct {
	Targets []string `json:"targets"`
	Ports   string   `json:"ports"` // "top" or a list such as 22,80,8000-8100
	Skip    []string `json:"skip,omitempty"`
	Gentle  bool     `json:"gentle,omitempty"`
	Passive bool     `json:"passive,omitempty"`
	Network string   `json:"network,omitempty"`
	// Credentials names saved logins (by ID) to sign in to hosts with for
	// a credentialed scan; empty means a network-only scan.
	Credentials []string `json:"credentials,omitempty"`
	// Scanner picks who scans: "" lets Vigil decide (each scanner its
	// networks, the rest shared out), "local" is this server, anything
	// else a scanner's ID.
	Scanner string `json:"scanner,omitempty"`
}

// Part is the share of a scan one worker runs: this server ("local") or a
// scanner. A scan without scanners has one part, run by the server.
type Part struct {
	ID      string   `json:"id"`
	Targets []string `json:"targets"`
	// Workers may run it; Worker runs it now, or ran it last.
	Workers    []string  `json:"workers"`
	Worker     string    `json:"worker,omitempty"`
	Status     string    `json:"status"`
	Error      string    `json:"error,omitempty"`
	Attempts   int       `json:"attempts,omitempty"`
	Started    time.Time `json:"started,omitzero"`
	Finished   time.Time `json:"finished,omitzero"`
	ProbesDone int       `json:"probes_done"`
	ProbesAll  int       `json:"probes_all"`
}

// Scan is one scan's record.
type Scan struct {
	ID         string      `json:"id"`
	Request    ScanRequest `json:"request"`
	Status     string      `json:"status"`
	By         string      `json:"by"`
	Created    time.Time   `json:"created"`
	Started    time.Time   `json:"started,omitzero"`
	Finished   time.Time   `json:"finished,omitzero"`
	Error      string      `json:"error,omitempty"`
	Hosts      int         `json:"hosts"`
	OpenPorts  int         `json:"open_ports"`
	Findings   int         `json:"findings"`
	KEV        int         `json:"kev"`
	ProbesDone int         `json:"probes_done"`
	ProbesAll  int         `json:"probes_all"`
	Parts      []Part      `json:"parts,omitempty"`
}

// Finding states.
const (
	StateOpen          = "open"
	StateFixed         = "fixed"
	StateAccepted      = "accepted"
	StateFalsePositive = "false_positive"
)

// ValidState reports whether s is a state people may set.
func ValidState(s string) bool {
	switch s {
	case StateOpen, StateAccepted, StateFalsePositive:
		return true
	}
	return false
}

// Tracked is a finding with its history across scans.
type Tracked struct {
	model.Finding
	State     string    `json:"state"`
	Note      string    `json:"note,omitempty"`
	LastSeen  time.Time `json:"last_seen"`
	FixedAt   time.Time `json:"fixed_at,omitzero"`
	ChangedBy string    `json:"changed_by,omitempty"`
	ScanID    string    `json:"scan_id"`
}

// Scope is the allowlist as people edit it.
type Scope struct {
	Networks  []string  `json:"networks"`
	Domains   []string  `json:"domains"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	Updated   time.Time `json:"updated,omitzero"`
}

// Store is the data folder.
type Store struct {
	dir string
	mu  sync.Mutex

	scans    map[string]*Scan
	findings map[string]*Tracked
	scope    Scope
}

// Open loads (or creates) the data folder.
func Open(dir string) (*Store, error) {
	for _, d := range []string{dir, filepath.Join(dir, "scans")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	s := &Store{dir: dir, scans: map[string]*Scan{}, findings: map[string]*Tracked{}}
	if err := readJSON(filepath.Join(dir, "scope.json"), &s.scope); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := readJSON(filepath.Join(dir, "findings.json"), &s.findings); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var scans []*Scan
	if err := readJSON(filepath.Join(dir, "scans.json"), &scans); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, sc := range scans {
		// A scan that was running when Vigil stopped did not finish.
		if sc.Status == ScanRunning || sc.Status == ScanQueued || sc.Status == ScanStopping {
			sc.Status, sc.Error = ScanFailed, "Vigil stopped before the scan finished"
			for i := range sc.Parts {
				if p := &sc.Parts[i]; p.Status == ScanRunning || p.Status == ScanQueued || p.Status == ScanStopping {
					p.Status = ScanFailed
				}
			}
		}
		s.scans[sc.ID] = sc
	}
	return s, nil
}

// Dir is the data folder.
func (s *Store) Dir() string { return s.dir }

// Scope returns the allowlist.
func (s *Store) Scope() Scope {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scope
}

// SetScope replaces the allowlist.
func (s *Store) SetScope(sc Scope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writeJSON(filepath.Join(s.dir, "scope.json"), sc); err != nil {
		return err
	}
	s.scope = sc
	return nil
}

// AddScan records a new scan.
func (s *Store) AddScan(sc *Scan) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scans[sc.ID] = sc
	return s.saveScansLocked()
}

// UpdateScan changes a scan with fn and saves it.
func (s *Store) UpdateScan(id string, fn func(*Scan)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, ok := s.scans[id]
	if !ok {
		return fmt.Errorf("no scan %s", id)
	}
	fn(sc)
	return s.saveScansLocked()
}

// SetProgress records discovery progress without writing to disk.
func (s *Store) SetProgress(id string, done, total int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sc, ok := s.scans[id]; ok {
		sc.ProbesDone, sc.ProbesAll = done, total
	}
}

// SetPartProgress records a part's discovery progress, and the scan's
// as the sum of its parts', without writing to disk.
func (s *Store) SetPartProgress(id, part string, done, total int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, ok := s.scans[id]
	if !ok {
		return
	}
	sc.ProbesDone, sc.ProbesAll = 0, 0
	for i := range sc.Parts {
		p := &sc.Parts[i]
		if p.ID == part {
			p.ProbesDone, p.ProbesAll = done, total
		}
		sc.ProbesDone += p.ProbesDone
		sc.ProbesAll += p.ProbesAll
	}
}

// Scan returns a copy of one scan.
func (s *Store) Scan(id string) (Scan, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, ok := s.scans[id]
	if !ok {
		return Scan{}, false
	}
	return sc.clone(), true
}

// Scans returns every scan, newest first.
func (s *Store) Scans() []Scan {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Scan, 0, len(s.scans))
	for _, sc := range s.scans {
		out = append(out, sc.clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

func (sc *Scan) clone() Scan {
	c := *sc
	c.Parts = append([]Part(nil), sc.Parts...)
	return c
}

func (s *Store) saveScansLocked() error {
	list := make([]*Scan, 0, len(s.scans))
	for _, sc := range s.scans {
		list = append(list, sc)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Created.After(list[j].Created) })
	for len(list) > MaxScans {
		old := list[len(list)-1]
		list = list[:len(list)-1]
		delete(s.scans, old.ID)
		_ = os.Remove(s.resultPath(old.ID))
	}
	return writeJSON(filepath.Join(s.dir, "scans.json"), list)
}

func (s *Store) resultPath(id string) string {
	return filepath.Join(s.dir, "scans", safeName(id)+".json")
}

// Result loads a scan's full result.
func (s *Store) Result(id string) (*model.ScanResult, error) {
	var r model.ScanResult
	if err := readJSON(s.resultPath(id), &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// SaveResult stores a finished scan's result and updates the finding
// states: what the scan found is open (or reopened if it was fixed), and
// an open finding that the scan covered (covered reports it: the same
// host, a port it scanned, a check it ran) and no longer finds is fixed. Accepted and false-positive findings keep their state.
func (s *Store) SaveResult(scanID string, r *model.ScanResult, covered func(model.Finding) bool) error {
	if err := writeJSON(s.resultPath(scanID), r); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := r.FinishedAt
	seen := map[string]bool{}
	for _, f := range r.Findings {
		seen[f.ID] = true
		t, ok := s.findings[f.ID]
		if !ok {
			s.findings[f.ID] = &Tracked{Finding: f, State: StateOpen, LastSeen: now, ScanID: scanID}
			continue
		}
		first := t.FirstSeen
		t.Finding = f
		t.FirstSeen = first
		t.LastSeen, t.ScanID = now, scanID
		if t.State == StateFixed {
			t.State, t.FixedAt, t.ChangedBy = StateOpen, time.Time{}, "scan "+scanID
		}
	}
	for id, t := range s.findings {
		if seen[id] || t.State != StateOpen || !covered(t.Finding) {
			continue
		}
		t.State, t.FixedAt, t.ChangedBy = StateFixed, now, "scan "+scanID
	}
	return writeJSON(filepath.Join(s.dir, "findings.json"), s.findings)
}

// Findings returns tracked findings in the given state ("" for all),
// highest risk first.
func (s *Store) Findings(state string) []Tracked {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Tracked
	for _, t := range s.findings {
		if state == "" || t.State == state {
			out = append(out, *t)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// SetFindingState changes a finding's state by hand.
func (s *Store) SetFindingState(id, state, note, by string) error {
	if !ValidState(state) {
		return fmt.Errorf("unknown state %q", state)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.findings[id]
	if !ok {
		return fmt.Errorf("no finding %s", id)
	}
	t.State, t.Note, t.ChangedBy = state, strings.TrimSpace(note), by
	if state != StateFixed {
		t.FixedAt = time.Time{}
	}
	return writeJSON(filepath.Join(s.dir, "findings.json"), s.findings)
}

// Hosts returns the open services of every host, each as the newest
// finished scan that found it saw it.
func (s *Store) Hosts() ([]model.Service, error) {
	scans := s.Scans()
	byHost := map[string][]model.Service{}
	done := map[string]bool{}
	for _, sc := range scans {
		if sc.Status != ScanDone {
			continue
		}
		r, err := s.Result(sc.ID)
		if err != nil {
			continue
		}
		local := map[string][]model.Service{}
		for _, svc := range r.Services {
			local[svc.IP] = append(local[svc.IP], svc)
		}
		for ip, svcs := range local {
			if !done[ip] {
				byHost[ip] = svcs
			}
		}
		for ip := range local {
			done[ip] = true
		}
	}
	var out []model.Service
	for _, svcs := range byHost {
		out = append(out, svcs...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IP != out[j].IP {
			return out[i].IP < out[j].IP
		}
		return out[i].Port < out[j].Port
	})
	return out, nil
}

func safeName(id string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '_'
	}, id)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// WriteJSON writes v to path whole, readable by this user only.
func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return WriteFile(path, b)
}

// WriteFile replaces path with b atomically, with mode 0600.
func WriteFile(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}
