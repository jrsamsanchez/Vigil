// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package vulndb

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
)

func msrcDB(t *testing.T) (*DB, *feeds) {
	t.Helper()
	f := newFeeds(t)
	c := &clock{t: testNow}
	cfg := f.config(c)
	cfg.NVD, cfg.KEV, cfg.EPSS, cfg.OSV = Off, Off, Off, Off
	d, err := Open(t.TempDir(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.WindowsVulns(context.Background(), &model.Inventory{OS: "windows", WindowsProduct: "Windows 11 Pro", WindowsBuild: "10.0.22631.1"}); !errors.Is(err, ErrNotSynced) {
		t.Fatalf("before a sync: %v", err)
	}
	if err := d.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	return d, f
}

func windowsCVEs(t *testing.T, d *DB, inv *model.Inventory) (string, []model.PackageVuln) {
	t.Helper()
	inv.OS = "windows"
	vs, err := d.WindowsVulns(context.Background(), inv)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, v := range vs {
		ids = append(ids, v.CVE)
	}
	sort.Strings(ids)
	return strings.Join(ids, ","), vs
}

func TestWindowsByBuild(t *testing.T) {
	d, f := msrcDB(t)
	// The 2019 document is older than 36 months; the forged ID is never
	// asked for.
	f.mu.Lock()
	if f.hits["/msrc/cvrf/2019-Jan"] != 0 || len(f.hits) != 3 {
		t.Errorf("requests %v", f.hits)
	}
	f.mu.Unlock()
	if st := statusOf(t, d, "microsoft"); st.Records != 5 || st.Error != "" {
		t.Errorf("status %+v (Office and rows of other products are not kept)", st)
	}

	// October's cumulative update installed: November's CVEs apply.
	got, vs := windowsCVEs(t, d, &model.Inventory{WindowsProduct: "Windows 11 Pro", WindowsBuild: "10.0.22631.4317",
		WindowsDisplayVersion: "23H2", Arch: "AMD64", KBs: []string{"KB5044285"}})
	if got != "CVE-2024-43451,CVE-2024-49039" {
		t.Fatalf("got %s", got)
	}
	v := vs[0]
	if v.CVE != "CVE-2024-49039" || v.Fixed != "KB5046633" || v.Advisory != "KB5046633" || v.CVSS != 8.8 || v.Severity != "high" ||
		v.Package != "Windows 11 Version 23H2 for x64-based Systems" || v.Source != "microsoft" || v.Installed != "10.0.22631.4317" ||
		!strings.Contains(v.Summary, "10.0.22631.4460") {
		t.Errorf("first: %+v", v)
	}

	// November's update: the build says so, even with no KB listed.
	if got, _ := windowsCVEs(t, d, &model.Inventory{WindowsProduct: "Windows 11 Pro", WindowsBuild: "10.0.22631.4460"}); got != "" {
		t.Errorf("up to date: %s", got)
	}
	// A later build (a later cumulative update) fixes everything before.
	if got, _ := windowsCVEs(t, d, &model.Inventory{WindowsProduct: "Windows 11 Pro", WindowsBuild: "10.0.22631.4602"}); got != "" {
		t.Errorf("later: %s", got)
	}
	// An older build with November's KB listed: November's CVEs are
	// fixed by the KB; October's apply. Windows 11 calls itself Windows 10
	// in the registry: the build says it is Windows 11.
	got, vs = windowsCVEs(t, d, &model.Inventory{WindowsProduct: "Windows 10 Enterprise", WindowsBuild: "10.0.22631.4000", KBs: []string{"5046633"}})
	if got != "CVE-2024-43572,CVE-2024-43583" {
		t.Errorf("old build: %s", got)
	}
	for _, v := range vs {
		if v.CVE == "CVE-2024-43583" && (v.Severity != "critical" || v.CVSS != 0 || v.Fixed != "KB5044285") {
			t.Errorf("severity from Microsoft: %+v", v)
		}
	}

	// Windows Server 2022 and Windows 10 22H2.
	if got, _ := windowsCVEs(t, d, &model.Inventory{WindowsProduct: "Windows Server 2022 Datacenter", WindowsBuild: "10.0.20348.2700"}); got != "CVE-2024-43572" {
		t.Errorf("server: %s", got)
	}
	if got, _ := windowsCVEs(t, d, &model.Inventory{WindowsProduct: "Windows 10 Pro", WindowsBuild: "10.0.19045.5000", WindowsDisplayVersion: "22H2"}); got != "CVE-2024-43451" {
		t.Errorf("windows 10: %s", got)
	}
}

func TestWindowsNotGuessed(t *testing.T) {
	d, _ := msrcDB(t)
	ctx := context.Background()
	for _, inv := range []*model.Inventory{
		{OS: "windows", WindowsProduct: "Windows 7 Professional", WindowsBuild: "6.1.7601.24544"},
		{OS: "windows", WindowsProduct: "Windows 11 Pro", WindowsBuild: "10.0.22631.4317", Arch: "ARM64"}, // no ARM64 rows in the fixture
		{OS: "windows", WindowsProduct: "Windows Server 2012 R2", WindowsBuild: "6.3.9600.0"},
		{OS: "windows", WindowsProduct: "Windows 11 Pro", WindowsBuild: ""},
		{OS: "windows", WindowsProduct: "Windows 11 Pro", WindowsBuild: "10.0.x.1"},
	} {
		if v, err := d.WindowsVulns(ctx, inv); !errors.Is(err, ErrNotCovered) || v != nil {
			t.Errorf("%+v: %v %v", inv, v, err)
		}
	}
	if v, err := d.WindowsVulns(ctx, &model.Inventory{OS: "linux"}); v != nil || err != nil {
		t.Errorf("linux: %v %v", v, err)
	}
}

func TestWindowsProductNames(t *testing.T) {
	for _, c := range []struct {
		product, arch, build, want string
	}{
		{"Windows 11 Pro", "", "10.0.26100.2314", "Windows 11 Version 24H2 for x64-based Systems"},
		{"Windows 10 Pro", "x86", "10.0.19045.5131", "Windows 10 Version 22H2 for 32-bit Systems"},
		{"Windows 10 Enterprise LTSC 2019", "amd64", "10.0.17763.6532", "Windows 10 Version 1809 for x64-based Systems"},
		{"Windows 11 Home", "ARM64", "10.0.22621.4460", "Windows 11 Version 22H2 for ARM64-based Systems"},
		{"Windows Server 2025 Standard", "", "10.0.26100.2314", "Windows Server 2025"},
		{"Windows Server 2019 Datacenter", "", "10.0.17763.6532", "Windows Server 2019"},
		{"Windows 10 Enterprise 2015 LTSB", "", "10.0.10240.20826", "Windows 10 for x64-based Systems"},
	} {
		b, ok := parseBuild(c.build)
		if !ok {
			t.Fatalf("parseBuild(%s)", c.build)
		}
		names := windowsProductNames(&model.Inventory{WindowsProduct: c.product, Arch: c.arch}, b)
		if len(names) == 0 || names[0] != c.want {
			t.Errorf("%s %s: %v", c.product, c.build, names)
		}
	}
}

func TestMSRCChangedDocumentOnly(t *testing.T) {
	d, f := msrcDB(t)
	f.mu.Lock()
	f.hits = map[string]int{}
	f.mu.Unlock()
	d.cfg.Now = func() time.Time { return testNow.Add(Fresh) }
	if err := d.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hits["/msrc/cvrf/2024-Oct"] != 0 || f.hits["/msrc/updates"] != 1 {
		t.Errorf("an unchanged document was fetched again: %v", f.hits)
	}
}

func TestParseCVRFErrors(t *testing.T) {
	if _, _, err := parseCVRF([]byte("{"), "x"); err == nil {
		t.Error("no error")
	}
	rows, cur, err := parseCVRF(readFixture(t, "msrc/2024-Oct.json"), "2024-Oct")
	if err != nil || cur != "2024-10-22T07:00:00Z" {
		t.Fatal(err, cur)
	}
	if _, ok := rows["Microsoft Office 2019 for 64-bit editions"]; ok {
		t.Error("Office rows kept")
	}
	// Windows 10 22H2 is named only in the branches.
	if len(rows["Windows 10 Version 22H2 for x64-based Systems"]) != 0 {
		t.Error("a product with no remediation has rows")
	}
	for _, r := range rows["Windows 11 Version 23H2 for x64-based Systems"] {
		if r.CVE == "CVE-2024-38000" && r.Build != "" {
			t.Errorf("%+v", r)
		}
		if !strings.HasPrefix(r.KB, "KB") {
			t.Errorf("KB %q", r.KB)
		}
	}
}
