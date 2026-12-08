// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package credscan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jrsamsanchez/vigil/internal/intel"
	"github.com/jrsamsanchez/vigil/internal/model"
	"github.com/jrsamsanchez/vigil/internal/vulndb"
)

var ubuntuInv = &model.Inventory{Host: "web1", IP: "10.0.0.5", OS: "linux", DistroID: "ubuntu", VersionID: "22.04",
	Packages: []model.Package{{Name: "openssh-server", Source: "openssh", Version: "1:8.9p1-3ubuntu0.10", Format: "deb"}}}

func TestFindings(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	vulns := []model.PackageVuln{
		{CVE: "CVE-2024-6387", Package: "openssh", Installed: "1:8.9p1-3ubuntu0.10", Fixed: "1:8.9p1-3ubuntu0.11", Advisory: "USN-6859-1", Source: "ubuntu", CVSS: 8.1},
		{CVE: "CVE-2024-6387", Package: "openssh", Installed: "1:8.9p1-3ubuntu0.10", Fixed: "1:8.9p1-3ubuntu0.11"}, // duplicate
		{CVE: "CVE-2023-1111", Package: "openssh", Installed: "1:8.9p1-3ubuntu0.10", Fixed: "1:8.9p1-3ubuntu0.11", Severity: "Important"},
		{CVE: "CVE-2023-2222", Package: "openssh", Installed: "1", Severity: "Low"},
	}
	fs := Findings(ubuntuInv, vulns, now)
	if len(fs) != 3 {
		t.Fatalf("got %d findings: %+v", len(fs), fs)
	}
	f := fs[2]
	if f.ID != "10.0.0.5:0:CVE-2024-6387:openssh" || f.Port != 0 || f.Host != "web1" || f.Confidence != model.ConfidencePackage ||
		f.Source != "vigil-credscan" || f.Title != "CVE-2024-6387 in openssh (Ubuntu 22.04)" || f.Severity != model.SevHigh ||
		f.Remediation != "Upgrade openssh to 1:8.9p1-3ubuntu0.11 or later (USN-6859-1)" || f.Product != "openssh" ||
		f.Version != "1:8.9p1-3ubuntu0.10" || !f.FirstSeen.Equal(now) {
		t.Errorf("finding = %+v", f)
	}
	if fs[0].Severity != model.SevHigh || fs[1].Severity != model.SevLow {
		t.Errorf("advisory ratings: %s %s", fs[0].Severity, fs[1].Severity)
	}

	win := &model.Inventory{IP: "10.0.0.9", OS: "windows", WindowsProduct: "Windows 11 Pro", WindowsDisplayVersion: "23H2", WindowsBuild: "10.0.22631.4460"}
	fs = Findings(win, []model.PackageVuln{{CVE: "CVE-2024-43451", Package: "Windows 11 Version 23H2 for x64-based Systems", Fixed: "KB5046633", Severity: "Critical"}}, now)
	if len(fs) != 1 || fs[0].Severity != model.SevCritical || !strings.HasPrefix(fs[0].Remediation, "Install KB5046633") ||
		fs[0].Title != "CVE-2024-43451 in Windows 11 Version 23H2 for x64-based Systems (Windows 11 Pro 23H2)" {
		t.Errorf("windows finding = %+v", fs)
	}
}

func TestSettle(t *testing.T) {
	network := []model.Finding{
		{ID: "a", IP: "10.0.0.5", Port: 22, CVE: "CVE-2024-6387", Confidence: model.ConfidenceVersionOnly},   // still applies: kept
		{ID: "b", IP: "10.0.0.5", Port: 22, CVE: "CVE-2023-48795", Confidence: model.ConfidenceVersionOnly},  // fixed: dropped
		{ID: "c", IP: "10.0.0.5", Port: 22, CVE: "CVE-2023-0001", Confidence: model.ConfidenceVersion},       // not version_only: kept
		{ID: "d", IP: "10.0.0.6", Port: 22, CVE: "CVE-2023-48795", Confidence: model.ConfidenceVersionOnly},  // another host: kept
		{ID: "e", IP: "10.0.0.5", Port: 443, Title: "Weak TLS", Confidence: model.ConfidenceConfirmed},       // no CVE: kept
		{ID: "f", Host: "10.0.0.5", Port: 80, CVE: "CVE-2022-9999", Confidence: model.ConfidenceVersionOnly}, // IP only in Host: dropped
	}
	vulns := []model.PackageVuln{{CVE: "CVE-2024-6387", Package: "openssh"}}
	var ids []string
	for _, f := range Settle(network, ubuntuInv, vulns) {
		ids = append(ids, f.ID)
	}
	if !slices.Equal(ids, []string{"a", "c", "d", "e"}) {
		t.Errorf("Settle kept %v", ids)
	}
	// No packages read: nothing is settled.
	if got := Settle(network, &model.Inventory{IP: "10.0.0.5", OS: "linux"}, nil); len(got) != len(network) {
		t.Errorf("an empty inventory settled findings: %d left", len(got))
	}
}

// fakeQuerier answers from fixed lists.
type fakeQuerier struct {
	mu   sync.Mutex
	pkgs []model.PackageVuln
	win  []model.PackageVuln
	err  error
	seen []*model.Inventory
}

func (q *fakeQuerier) ProductCVEs(context.Context, string, string, string) ([]intel.CVE, error) {
	return nil, nil
}
func (q *fakeQuerier) KEV(string) (intel.KEVEntry, bool)   { return intel.KEVEntry{}, false }
func (q *fakeQuerier) EPSS(string) (intel.EPSSScore, bool) { return intel.EPSSScore{}, false }
func (q *fakeQuerier) Status() []vulndb.SourceStatus       { return nil }
func (q *fakeQuerier) PackageVulns(_ context.Context, inv *model.Inventory) ([]model.PackageVuln, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.seen = append(q.seen, inv)
	return q.pkgs, q.err
}
func (q *fakeQuerier) WindowsVulns(_ context.Context, inv *model.Inventory) ([]model.PackageVuln, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.seen = append(q.seen, inv)
	return q.win, q.err
}

var _ vulndb.Querier = (*fakeQuerier)(nil)

func TestRun(t *testing.T) {
	v, _ := openTestVault(t)
	key, signer := testKey(t, "")
	f := newFakeSSH(t, signer.PublicKey(), "", linuxAnswers(t, "ubuntu-os-release", string(cmdDpkg), "ubuntu-dpkg.txt"))
	// A login that does not work, tried first, then one that does.
	bad, err := v.Save(Input{Name: "Old password", Kind: KindSSH, Username: "scan", Auth: AuthPassword, Password: testPassword, Port: f.port}, "a")
	if err != nil {
		t.Fatal(err)
	}
	good, err := v.Save(Input{Name: "Scan key", Kind: KindSSH, Username: "scan", Auth: AuthKey, PrivateKey: key, Port: f.port}, "a")
	if err != nil {
		t.Fatal(err)
	}
	win, err := v.Save(Input{Name: "Windows", Kind: KindWinRM, Username: "scan", Password: testPassword}, "a")
	if err != nil {
		t.Fatal(err)
	}
	services := []model.Service{
		{Host: "web1", IP: "127.0.0.1", Port: f.port, Protocol: "tcp"},
		{Host: "web1", IP: "127.0.0.1", Port: 80, Protocol: "tcp"},
		{Host: "printer", IP: "127.0.0.2", Port: 9100, Protocol: "tcp"}, // no login applies
		{Host: "win1", IP: "127.0.0.3", Port: 5985, Protocol: "tcp"},    // plain HTTP only: tried on 5986, fails
	}
	q := &fakeQuerier{pkgs: []model.PackageVuln{{CVE: "CVE-2024-6387", Package: "openssh", Installed: "1:8.9p1-3ubuntu0.10", Fixed: "1:8.9p1-3ubuntu0.11", CVSS: 8.1}}}
	// 127.0.0.3 is not on every system's loopback: answer for it here.
	old := collectFn
	t.Cleanup(func() { collectFn = old })
	collectFn = func(ctx context.Context, host, ip string, port int, c Credential, hk *HostKeys) (*model.Inventory, error) {
		if ip == "127.0.0.3" {
			if port != 5986 {
				t.Errorf("WinRM tried on port %d", port)
			}
			return nil, errors.New("connection refused")
		}
		return old(ctx, host, ip, port, c, hk)
	}
	var wanted []string
	var mu sync.Mutex
	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&syncWriter{w: &logBuf}, nil))
	invs, fs, warns := Run(context.Background(), q, func(inv *model.Inventory) {
		mu.Lock()
		wanted = append(wanted, inv.DistroID+":"+inv.VersionID)
		mu.Unlock()
	}, v, []string{bad.ID, good.ID, win.ID, "gone-login"}, services, log)

	if len(invs) != 1 || invs[0].Host != "web1" || invs[0].IP != "127.0.0.1" || len(invs[0].Packages) != 5 {
		t.Fatalf("inventories = %+v", invs)
	}
	if !slices.Equal(wanted, []string{"ubuntu:22.04"}) {
		t.Errorf("want called with %v", wanted)
	}
	if len(fs) != 1 || fs[0].ID != "127.0.0.1:0:CVE-2024-6387:openssh" || fs[0].Host != "web1" {
		t.Errorf("findings = %+v", fs)
	}
	joined := strings.Join(warns, "\n")
	if !strings.Contains(joined, "gone-login") || !strings.Contains(joined, "win1 (127.0.0.3)") || !strings.Contains(joined, `"Windows"`) {
		t.Errorf("warnings = %q", warns)
	}
	if strings.Contains(joined, "Old password") {
		t.Errorf("a warning for a login that was followed by one that worked: %q", warns)
	}
	for name, s := range map[string]string{"warnings": joined, "log": logBuf.String()} {
		if strings.Contains(s, testPassword) || strings.Contains(s, "PRIVATE KEY") {
			t.Errorf("the %s hold a secret", name)
		}
	}
	f.check()

	// A database error is a warning, not a finding, and the inventory stays.
	q.err = errors.New("no advisories for this release")
	invs, fs, warns = Run(context.Background(), q, nil, v, []string{good.ID}, services[:1], nil)
	if len(invs) != 1 || len(fs) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "could not be matched") {
		t.Errorf("with a database error: %d invs, %v, %q", len(invs), fs, warns)
	}
}

func TestRunConcurrency(t *testing.T) {
	v, _ := openTestVault(t)
	in, _ := v.Save(Input{Name: "k", Kind: KindWinRM, Username: "scan", Password: testPassword}, "a")
	var mu sync.Mutex
	cur, peak := 0, 0
	old := collectFn
	t.Cleanup(func() { collectFn = old })
	collectFn = func(ctx context.Context, host, ip string, port int, c Credential, hk *HostKeys) (*model.Inventory, error) {
		mu.Lock()
		cur++
		peak = max(peak, cur)
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		cur--
		mu.Unlock()
		if port != 5986 {
			t.Errorf("WinRM tried on port %d", port)
		}
		return &model.Inventory{Host: host, IP: ip, OS: "windows", WindowsBuild: "10.0.1.1"}, nil
	}
	var services []model.Service
	for i := range 30 {
		services = append(services, model.Service{IP: fmt.Sprintf("10.1.0.%d", i+1), Port: 5986, Protocol: "tcp"})
	}
	invs, _, _ := Run(context.Background(), &fakeQuerier{}, nil, v, []string{in.ID}, services, nil)
	if len(invs) != 30 {
		t.Fatalf("%d inventories", len(invs))
	}
	if peak > MaxHosts || peak < 2 {
		t.Errorf("peak concurrency %d, want 2..%d", peak, MaxHosts)
	}
}

type syncWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}
