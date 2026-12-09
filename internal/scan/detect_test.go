// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jrsamsanchez/vigil/internal/fingerprint"
	"github.com/jrsamsanchez/vigil/internal/intel"
	"github.com/jrsamsanchez/vigil/internal/model"
)

type fakeLocal struct {
	cves map[string][]intel.CVE
	pkgs func(inv *model.Inventory) ([]model.PackageVuln, error)
	inv  *model.Inventory
}

func (f *fakeLocal) ProductCVEs(_ context.Context, _, vendor, product string) ([]intel.CVE, error) {
	return f.cves[vendor+":"+product], nil
}
func (f *fakeLocal) KEV(string) (intel.KEVEntry, bool)   { return intel.KEVEntry{}, false }
func (f *fakeLocal) EPSS(string) (intel.EPSSScore, bool) { return intel.EPSSScore{}, false }
func (f *fakeLocal) PackageVulns(_ context.Context, inv *model.Inventory) ([]model.PackageVuln, error) {
	f.inv = inv
	return f.pkgs(inv)
}

func identified(banner string) model.Service {
	s := model.Service{Host: "h", IP: "192.0.2.1", Port: 22, Protocol: "tcp", Banner: banner}
	fingerprint.Identify(&s)
	return s
}

func TestSSHBannerMatchesDistributionPackages(t *testing.T) {
	upstream := []intel.CVE{{ID: "CVE-2023-38408", CVSS: 9.8, Criteria: []intel.Criterion{{EndExcl: "9.3", Vulnerable: true}}}}
	local := &fakeLocal{
		cves: map[string][]intel.CVE{"openbsd:openssh": upstream},
		pkgs: func(*model.Inventory) ([]model.PackageVuln, error) {
			return []model.PackageVuln{{CVE: "CVE-2024-6387", Package: "openssh", Installed: "1:8.9p1-3ubuntu0.6", Fixed: "1:8.9p1-3ubuntu0.10", Advisory: "USN-6859-1", CVSS: 8.1}}, nil
		},
	}
	s := identified("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")
	fs, err := matchCVEs(context.Background(), local, nil, nil, []model.Service{s}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if local.inv == nil || local.inv.DistroID != "ubuntu" || local.inv.VersionID != "22.04" || local.inv.Packages[0].Version != "1:8.9p1-3ubuntu0.6" {
		t.Fatalf("inventory: %+v", local.inv)
	}
	if len(fs) != 1 || fs[0].CVE != "CVE-2024-6387" || fs[0].Confidence != model.ConfidencePackage {
		t.Fatalf("want only the package finding (upstream ranges skipped), got %+v", fs)
	}

	// Without synced advisories, upstream matching runs, marked version only.
	local.pkgs = func(*model.Inventory) ([]model.PackageVuln, error) { return nil, errors.New("not synced") }
	fs, _ = matchCVEs(context.Background(), local, nil, nil, []model.Service{s}, time.Now())
	if len(fs) != 1 || fs[0].CVE != "CVE-2023-38408" || fs[0].Confidence != model.ConfidenceVersionOnly {
		t.Fatalf("fallback: %+v", fs)
	}
}

func TestComponentsAreMatched(t *testing.T) {
	local := &fakeLocal{cves: map[string][]intel.CVE{
		"php:php":            {{ID: "CVE-2024-4577", CVSS: 9.8, Criteria: []intel.Criterion{{StartIncl: "8.1.0", EndExcl: "8.1.29", Vulnerable: true}}}},
		"apache:http_server": nil,
	}, pkgs: func(*model.Inventory) ([]model.PackageVuln, error) { return nil, nil }}
	s := model.Service{Host: "h", IP: "192.0.2.1", Port: 80, Banner: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.58 (Win64) PHP/8.1.10\r\n\r\n"}
	fingerprint.Identify(&s)
	fs, err := matchCVEs(context.Background(), local, nil, nil, []model.Service{s}, time.Now())
	if err != nil || len(fs) != 1 || fs[0].CVE != "CVE-2024-4577" || fs[0].Product != "PHP" || fs[0].Version != "8.1.10" {
		t.Fatalf("got %v %+v", err, fs)
	}
}

func TestHostOSAndEndOfLife(t *testing.T) {
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	ssh := identified("SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.7")
	web := model.Service{Host: "h", IP: "192.0.2.1", Port: 80, Banner: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.29 (Ubuntu)\r\n"}
	fingerprint.Identify(&web)
	smb := model.Service{Host: "w", IP: "192.0.2.2", Port: 445, OS: "Windows 7 or Server 2008 R2", Facts: map[string]string{"windows.build": "6.1.7601"}}
	hosts, fs := hostOS([]model.Service{web, ssh, smb}, now)
	if len(hosts) != 2 || hosts[0].OS != "Ubuntu 18.04" || hosts[0].OSSource != "ssh banner" || hosts[1].OSSource != "smb" {
		t.Fatalf("hosts: %+v", hosts)
	}
	if len(fs) != 2 || fs[0].ID != "h:22:vigil-eol-os" || fs[1].ID != "w:445:vigil-eol-os" {
		t.Fatalf("findings: %+v", fs)
	}
}
