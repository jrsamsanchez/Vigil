// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package vulndb

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jrsamsanchez/vigil/internal/model"
)

func TestEcosystemFor(t *testing.T) {
	for _, c := range []struct {
		id, version, name, feed, kind string
		ok                            bool
	}{
		{"debian", "12", "Debian:12", "Debian:12", "deb", true},
		{"ubuntu", "22.04", "Ubuntu:22.04:LTS", "Ubuntu:22.04:LTS", "deb", true},
		{"ubuntu", "23.10", "Ubuntu:23.10", "Ubuntu:23.10", "deb", true},
		{"rhel", "9.4", "Red Hat:enterprise_linux:9", "Red Hat", "rpm", true},
		{"almalinux", "9.3", "AlmaLinux:9", "AlmaLinux", "rpm", true},
		{"rocky", "8.9", "Rocky Linux:8", "Rocky Linux", "rpm", true},
		{"alpine", "3.19.1", "Alpine:v3.19", "Alpine:v3.19", "apk", true},
		{"debian", "", "", "", "", false},
		{"centos", "7", "", "", "", false},
		{"macos", "14.5", "", "", "", false},
	} {
		e, ok := EcosystemFor(c.id, c.version)
		if ok != c.ok || e.Name != c.name || e.Feed != c.feed || e.Kind != c.kind {
			t.Errorf("%s %s: %+v %v", c.id, c.version, e, ok)
		}
	}
}

func osvDB(t *testing.T) (*DB, *feeds) {
	t.Helper()
	f := newFeeds(t)
	c := &clock{t: testNow}
	cfg := f.config(c)
	cfg.NVD, cfg.KEV, cfg.EPSS, cfg.MSRC = Off, Off, Off, Off
	d, err := Open(t.TempDir(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d, f
}

func vulnsOf(t *testing.T, d *DB, inv *model.Inventory) map[string]model.PackageVuln {
	t.Helper()
	if err := d.Ensure(context.Background(), inv); err != nil {
		t.Fatal(err)
	}
	vs, err := d.PackageVulns(context.Background(), inv)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]model.PackageVuln{}
	for _, v := range vs {
		out[v.Package+" "+v.CVE] = v
	}
	return out
}

func TestOSVDebian(t *testing.T) {
	d, _ := osvDB(t)
	inv := func(ssh, ssl string) *model.Inventory {
		return &model.Inventory{OS: "linux", DistroID: "debian", VersionID: "12", Packages: []model.Package{
			{Name: "openssh-server", Source: "openssh", Version: ssh, Format: "deb"},
			{Name: "openssh-client", Source: "openssh", Version: ssh, Format: "deb"},
			{Name: "libssl3", Source: "openssl", Version: ssl, Format: "deb"},
			{Name: "openssh", Version: ssh, Format: "rpm"}, // another format: ignored
		}}
	}
	// Older than both fixes.
	got := vulnsOf(t, d, inv("1:9.2p1-2", "3.0.11-1~deb12u2"))
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	v := got["openssh CVE-2023-38408"]
	// The newest fix (DSA-5800-1, deb12u3) fixes both records.
	if v.Fixed != "1:9.2p1-2+deb12u3" || v.Advisory != "DSA-5800-1" || v.Source != "debian" || v.CVSS != 9.8 || v.Severity != "critical" || v.Installed != "1:9.2p1-2" {
		t.Errorf("CVE-2023-38408: %+v", v)
	}
	if v := got["openssh CVE-2024-6387"]; v.Fixed != "1:9.2p1-2+deb12u3" || v.Advisory != "DSA-5800-1" {
		t.Errorf("CVE-2024-6387: %+v", v)
	}
	if v := got["openssl CVE-2023-5678"]; v.Fixed != "3.0.13-1~deb12u1" || v.Severity != "low" || v.CVSS != 0 || v.Advisory != "" {
		t.Errorf("openssl: %+v", v)
	}
	// Equal to the fix: not reported; newer: not reported. The unfixed,
	// withdrawn and later-introduced CVEs never are.
	for _, ver := range []string{"1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u4", "1:9.4p1-1"} {
		if got := vulnsOf(t, d, inv(ver, "3.0.13-1~deb12u1")); len(got) != 0 {
			t.Errorf("%s: %+v", ver, got)
		}
	}
	// The openssl fix is a ~ version: 3.0.13-1~deb12u1 is newer than
	// 3.0.13-1~deb12u0 and older than 3.0.13-1.
	if got := vulnsOf(t, d, inv("1:9.4p1-1", "3.0.13-1")); len(got) != 0 {
		t.Errorf("3.0.13-1: %+v", got)
	}
	if st := statusOf(t, d, "osv:Debian:12"); st.Records != 4 || st.Error != "" {
		t.Errorf("status %+v", st)
	}
}

func TestOSVDebianSourceWithVersion(t *testing.T) {
	d, _ := osvDB(t)
	// dpkg names a source's version when it differs from the binary's.
	inv := &model.Inventory{OS: "linux", DistroID: "debian", VersionID: "12", Packages: []model.Package{
		{Name: "libssl3", Source: "openssl (3.0.11-1~deb12u2)", Version: "3.0.11-1~deb12u2+b1", Format: "deb"}}}
	got := vulnsOf(t, d, inv)
	if v := got["openssl CVE-2023-5678"]; v.Installed != "3.0.11-1~deb12u2" {
		t.Errorf("%+v", got)
	}
}

func TestOSVUbuntu(t *testing.T) {
	d, _ := osvDB(t)
	inv := func(v string) *model.Inventory {
		return &model.Inventory{OS: "linux", DistroID: "ubuntu", VersionID: "22.04", Packages: []model.Package{
			{Name: "openssh-server", Source: "openssh", Version: v, Format: "deb"}}}
	}
	got := vulnsOf(t, d, inv("1:8.9p1-3ubuntu0.1"))
	v, ok := got["openssh CVE-2023-38408"]
	if len(got) != 1 || !ok || v.Fixed != "1:8.9p1-3ubuntu0.3" || v.Advisory != "USN-6242-1" || v.Source != "ubuntu" || v.Severity != "medium" {
		t.Fatalf("got %+v", got)
	}
	for _, ver := range []string{"1:8.9p1-3ubuntu0.3", "1:8.9p1-3ubuntu0.10"} {
		if got := vulnsOf(t, d, inv(ver)); len(got) != 0 {
			t.Errorf("%s: %+v", ver, got)
		}
	}
}

func TestOSVRedHatFamily(t *testing.T) {
	d, f := osvDB(t)
	rhel := func(v string) *model.Inventory {
		return &model.Inventory{OS: "linux", DistroID: "rhel", VersionID: "9.2", Packages: []model.Package{
			{Name: "openssh-server", Source: "openssh-8.7p1-29.el9.src.rpm", Version: v, Format: "rpm"},
			{Name: "openssl", Source: "openssl", Version: "1:3.0.7-24.el9", Format: "rpm"}}}
	}
	got := vulnsOf(t, d, rhel("8.7p1-29.el9"))
	v := got["openssh CVE-2023-38408"]
	// 0:99-1 of the EUS and 90 streams is not RHEL 9's.
	if len(got) != 2 || v.Fixed != "0:8.7p1-30.el9_2" || v.Advisory != "RHSA-2023:4382" || v.Source != "redhat" || v.CVSS != 9.8 {
		t.Fatalf("got %+v", got)
	}
	if v := got["openssl CVE-2024-0727"]; v.Severity != "medium" || v.Fixed != "1:3.0.7-27.el9" {
		t.Errorf("openssl: %+v", v)
	}
	// An epoch of 0 written or not is the same version.
	if got := vulnsOf(t, d, rhel("0:8.7p1-30.el9_2")); got["openssh CVE-2023-38408"].CVE != "" {
		t.Errorf("fixed: %+v", got)
	}
	if got := vulnsOf(t, d, rhel("8.7p1-34.el9")); got["openssh CVE-2023-38408"].CVE != "" {
		t.Errorf("newer: %+v", got)
	}

	alma := &model.Inventory{OS: "linux", DistroID: "almalinux", VersionID: "8.8", Packages: []model.Package{
		{Name: "openssh-clients", Source: "openssh", Version: "8.0p1-17.el8_7", Format: "rpm"}}}
	got = vulnsOf(t, d, alma)
	// The bug fix ALBA names no CVE: left out.
	if v := got["openssh CVE-2023-38408"]; len(got) != 1 || v.Advisory != "ALSA-2023:4419" || v.Source != "alma" || v.Severity != "high" {
		t.Errorf("alma: %+v", got)
	}
	rocky := &model.Inventory{OS: "linux", DistroID: "rocky", VersionID: "9.1", Packages: []model.Package{
		{Name: "openssh-server", Version: "8.7p1-29.el9_1", Format: "rpm"}}}
	if got := vulnsOf(t, d, rocky); got["openssh-server CVE-2023-38408"].Advisory != "RLSA-2023:4419" {
		t.Errorf("rocky: %+v", got)
	}
	// Asked three times, the Red Hat download is fetched once.
	f.mu.Lock()
	before := f.hits["/osv/Red Hat/all.zip"]
	f.mu.Unlock()
	if before != 1 {
		t.Errorf("Red Hat download fetched %d times", before)
	}
}

func TestOSVAlpine(t *testing.T) {
	d, _ := osvDB(t)
	inv := func(v string) *model.Inventory {
		return &model.Inventory{OS: "linux", DistroID: "alpine", VersionID: "3.19.1", Packages: []model.Package{
			{Name: "openssh-server", Source: "openssh", Version: v, Format: "apk"}}}
	}
	if got := vulnsOf(t, d, inv("9.6_p1-r0")); len(got) != 0 {
		t.Errorf("fixed: %+v", got)
	}
	got := vulnsOf(t, d, inv("9.5_p1-r2"))
	if v := got["openssh CVE-2024-6387"]; v.Fixed != "9.6_p1-r0" || v.Source != "alpine" {
		t.Errorf("got %+v", got)
	}
}

func TestPackageVulnsNotCovered(t *testing.T) {
	d, _ := osvDB(t)
	ctx := context.Background()
	if v, err := d.PackageVulns(ctx, &model.Inventory{OS: "darwin", DistroID: "macos", VersionID: "14.5",
		Packages: []model.Package{{Name: "openssl", Version: "3.3.0", Format: "brew"}}}); v != nil || err != nil {
		t.Errorf("macOS: %v %v", v, err)
	}
	if _, err := d.PackageVulns(ctx, &model.Inventory{OS: "linux", DistroID: "centos", VersionID: "7"}); !errors.Is(err, ErrNotCovered) {
		t.Errorf("CentOS: %v", err)
	}
	if _, err := d.PackageVulns(ctx, &model.Inventory{OS: "linux", DistroID: "debian", VersionID: "11"}); !errors.Is(err, ErrNotSynced) {
		t.Errorf("not synced: %v", err)
	}
	// A release OSV.dev does not publish: the error is kept in Status.
	inv := &model.Inventory{OS: "linux", DistroID: "debian", VersionID: "99"}
	if err := d.Ensure(ctx, inv); err == nil || !strings.Contains(err.Error(), "could not download Debian 99 advisories") {
		t.Errorf("Ensure: %v", err)
	}
	if st := statusOf(t, d, "osv:Debian:99"); !strings.Contains(st.Error, "404") {
		t.Errorf("status %+v", st)
	}
}

func TestOSVZipIsReadSafely(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, b []byte) {
		w, _ := zw.Create(name)
		w.Write(b)
	}
	rec := []byte(`{"id":"CVE-2024-1001","affected":[{"package":{"name":"p","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2"}]}]}]}`)
	add("../../../escape.json", rec)
	add(`..\..\escape2.json`, rec)
	add("big.json", append([]byte(`{"id":"CVE-2024-1002","details":"`), bytes.Repeat([]byte("x"), maxOSVRecord)...))
	add("notes.txt", []byte("not json"))
	add("bad.json", []byte("{"))
	zw.Close()
	cwd, _ := os.Getwd()
	e, _ := EcosystemFor("debian", "12")
	xs, err := ReadOSVZipAll(context.Background(), bytes.NewReader(buf.Bytes()), int64(buf.Len()), []Ecosystem{e})
	if err != nil {
		t.Fatal(err)
	}
	// Both entries named to escape are read, in memory only.
	if len(xs[0].Advs) != 2 || len(xs[0].Pkgs["p"]) != 2 {
		t.Errorf("index %+v", xs[0])
	}
	for _, p := range []string{filepath.Join(cwd, "..", "..", "..", "escape.json"), filepath.Join(cwd, "escape.json")} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("an entry was written to %s", p)
		}
	}
	if _, err := ReadOSVZipAll(context.Background(), bytes.NewReader([]byte("not a zip")), 9, []Ecosystem{e}); err == nil {
		t.Error("not a zip: no error")
	}
	var empty bytes.Buffer
	zip.NewWriter(&empty).Close()
	if _, err := ReadOSVZipAll(context.Background(), bytes.NewReader(empty.Bytes()), int64(empty.Len()), []Ecosystem{e}); err == nil {
		t.Error("empty zip: no error")
	}
}

func TestOSVDownloadTooLarge(t *testing.T) {
	d, _ := osvDB(t)
	old := maxOSVZip
	maxOSVZip = 100
	defer func() { maxOSVZip = old }()
	err := d.Ensure(context.Background(), &model.Inventory{OS: "linux", DistroID: "debian", VersionID: "12"})
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("got %v", err)
	}
}

func TestMatchCapsVersionsOfOnePackage(t *testing.T) {
	e, _ := EcosystemFor("debian", "12")
	x := NewOSVIndex(e)
	if err := x.Add([]byte(`{"id":"CVE-2024-1001","affected":[{"package":{"name":"linux","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9999"}]}]}]}`)); err != nil {
		t.Fatal(err)
	}
	var pkgs []model.Package
	for i := range 1000 {
		pkgs = append(pkgs, model.Package{Name: "linux-image", Source: "linux", Version: "1." + strings.Repeat("1", i%50+1) + "-" + string(rune('a'+i%26)), Format: "deb"})
	}
	// One CVE per package name, however many versions.
	if got := x.Match(pkgs); len(got) != 1 {
		t.Errorf("%d results", len(got))
	}
}
