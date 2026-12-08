// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package vulndb

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
)

func TestKEVAndEPSS(t *testing.T) {
	f := newFeeds(t)
	c := &clock{t: testNow}
	cfg := f.config(c)
	cfg.NVD, cfg.OSV, cfg.MSRC = Off, Off, Off
	dir := t.TempDir()
	d, err := Open(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.KEV("CVE-2021-44228"); ok {
		t.Fatal("KEV answered before a sync")
	}
	if err := d.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	check := func(d *DB) {
		t.Helper()
		k, ok := d.KEV("cve-2021-44228")
		if !ok || k.DueDate != "2021-12-24" || k.KnownRansomware != "Known" || k.VendorProject != "Apache" {
			t.Errorf("KEV log4j: %+v %v", k, ok)
		}
		if k, ok := d.KEV("CVE-2023-38408"); !ok || k.CVEID != "CVE-2023-38408" {
			t.Errorf("KEV lower-case ID: %+v %v", k, ok)
		}
		if _, ok := d.KEV("CVE-2024-6387"); ok {
			t.Error("CVE-2024-6387 is not in the catalog")
		}
		e, ok := d.EPSS("CVE-2024-6387")
		if !ok || e.EPSS < 0.3799 || e.EPSS > 0.3801 {
			t.Errorf("EPSS repeated CVE keeps the last: %+v %v", e, ok)
		}
		if e, ok := d.EPSS("CVE-2021-44228"); !ok || e.Percentile < 0.999 {
			t.Errorf("EPSS log4j: %+v", e)
		}
		if _, ok := d.EPSS("CVE-2024-9999"); ok {
			t.Error("a score over 1 was kept")
		}
		if _, ok := d.EPSS("not a cve"); ok {
			t.Error("not a CVE")
		}
	}
	check(d)
	if st := statusOf(t, d, "kev"); st.Records != 2 || st.Error != "" {
		t.Errorf("kev status %+v", st)
	}
	if st := statusOf(t, d, "epss"); st.Records != 3 {
		t.Errorf("epss status %+v", st)
	}
	if st := statusOf(t, d, "nvd"); st.Error != "turned off" || st.Location != Off {
		t.Errorf("nvd status %+v", st)
	}
	// Opened again, both load from the disk.
	d2, err := Open(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	check(d2)
}

func TestParseKEVAndEPSSErrors(t *testing.T) {
	for _, b := range []string{``, `{}`, `{"vulnerabilities":[{"cveID":"x"}]}`, `[`} {
		if _, err := ParseKEV([]byte(b)); err == nil {
			t.Errorf("KEV %q: no error", b)
		}
	}
	for _, b := range []string{``, "cve,epss,percentile\n", "\x1f\x8bnot gzip", "cve,epss,percentile\nCVE-2024-1,x,y\n"} {
		if _, _, err := parseEPSS(strings.NewReader(b)); err == nil {
			t.Errorf("EPSS %q: no error", b)
		}
	}
	rows, date, err := parseEPSS(strings.NewReader(string(readFixture(t, "epss.csv"))))
	if err != nil || date != "2024-12-01" || len(rows) != 3 {
		t.Errorf("%v %q %v", len(rows), date, err)
	}
}

// failTransport fails the test if anything reaches the network.
type failTransport struct{ t *testing.T }

func (f failTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.t.Errorf("offline mode reached the network: %s", r.URL)
	return nil, errors.New("offline")
}

func TestOfflineFromLocalFolders(t *testing.T) {
	mirror := t.TempDir()
	write := func(name string, b []byte) {
		p := filepath.Join(mirror, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("nvd/nvdcve-2.0-2024.json.gz", gz(t, readFixture(t, "nvd-full.json")))
	write("nvd/notes.txt", []byte("not read"))
	write("kev/known_exploited_vulnerabilities.json", readFixture(t, "kev.json"))
	write("epss.csv.gz", gz(t, readFixture(t, "epss.csv")))
	// On Windows a folder cannot be named Debian:12; Debian_12 works
	// everywhere.
	write("osv/Debian_12/all.zip", osvZip(t, "Debian:12"))
	for _, n := range []string{"updates.json", "2024-Oct.json", "2024-Nov.json"} {
		write("msrc/"+n, readFixture(t, "msrc/"+n))
	}
	c := &clock{t: testNow}
	cfg := Config{
		NVD:  filepath.Join(mirror, "nvd"),
		KEV:  filepath.Join(mirror, "kev"),
		EPSS: filepath.Join(mirror, "epss.csv.gz"),
		OSV:  "file://" + filepath.ToSlash(filepath.Join(mirror, "osv")),
		MSRC: filepath.Join(mirror, "msrc"),
		HTTP: &http.Client{Transport: failTransport{t}},
		Now:  c.Now,
	}
	d, err := Open(t.TempDir(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	inv := &model.Inventory{OS: "linux", DistroID: "debian", VersionID: "12",
		Packages: []model.Package{{Name: "openssh-server", Source: "openssh", Version: "1:9.2p1-2+deb12u2", Format: "deb"}}}
	d.Want(inv)
	if err := d.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	cves, err := d.ProductCVEs(ctx, "a", "openbsd", "openssh")
	if err != nil || len(cves) != 2 {
		t.Errorf("NVD offline: %v %v", cves, err)
	}
	if _, ok := d.KEV("CVE-2021-44228"); !ok {
		t.Error("KEV offline")
	}
	if _, ok := d.EPSS("CVE-2021-44228"); !ok {
		t.Error("EPSS offline")
	}
	vulns, err := d.PackageVulns(ctx, inv)
	if err != nil || len(vulns) != 2 {
		t.Errorf("OSV offline: %+v %v", vulns, err)
	}
	win := &model.Inventory{OS: "windows", WindowsProduct: "Windows 11 Pro", WindowsBuild: "10.0.22631.4317"}
	if w, err := d.WindowsVulns(ctx, win); err != nil || len(w) != 2 {
		t.Errorf("MSRC offline: %+v %v", w, err)
	}
	for _, s := range d.Status() {
		if s.Error != "" || s.Synced == "" {
			t.Errorf("status %+v", s)
		}
	}
	// An unchanged NVD folder is not read again.
	before := statusOf(t, d, "nvd")
	os.RemoveAll(d.path("nvd", "staging-local"))
	if err := d.syncNVD(ctx); err != nil {
		t.Fatal(err)
	}
	if after := statusOf(t, d, "nvd"); after.Records != before.Records {
		t.Errorf("records %d then %d", before.Records, after.Records)
	}
}

func TestFailingSourceKeepsLastGoodCopy(t *testing.T) {
	f := newFeeds(t)
	c := &clock{t: testNow}
	d, err := Open(t.TempDir(), f.config(c))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	deb := &model.Inventory{OS: "linux", DistroID: "debian", VersionID: "12",
		Packages: []model.Package{{Name: "openssh-client", Source: "openssh", Version: "1:9.2p1-2", Format: "deb"}}}
	d.Want(deb)
	if err := d.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	good := map[string]SourceStatus{}
	for _, s := range d.Status() {
		if s.Error != "" || s.Records == 0 {
			t.Fatalf("first sync: %+v", s)
		}
		good[s.Name] = s
	}
	// A day later every source is broken.
	c.Add(25 * time.Hour)
	for _, p := range []string{"/nvd", "/kev.json", "/epss", "/osv", "/msrc"} {
		f.fail.Store(p, true)
	}
	err = d.Sync(ctx)
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{"National Vulnerability Database", "Known Exploited", "EPSS", "Debian 12 advisories", "Microsoft"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not name %s: %v", want, err)
		}
	}
	for _, s := range d.Status() {
		g := good[s.Name]
		if s.Error == "" || !strings.Contains(s.Error, "500") || s.Synced != g.Synced || s.Records != g.Records {
			t.Errorf("after a failure: %+v, before %+v", s, g)
		}
	}
	// Every query still answers from the last good copy.
	if cves, err := d.ProductCVEs(ctx, "a", "openbsd", "openssh"); err != nil || len(cves) != 2 {
		t.Errorf("NVD: %v %v", cves, err)
	}
	if _, ok := d.KEV("CVE-2021-44228"); !ok {
		t.Error("KEV lost")
	}
	if _, ok := d.EPSS("CVE-2021-44228"); !ok {
		t.Error("EPSS lost")
	}
	if v, err := d.PackageVulns(ctx, deb); err != nil || len(v) == 0 {
		t.Errorf("OSV: %v %v", v, err)
	}
	win := &model.Inventory{OS: "windows", WindowsProduct: "Windows 11 Pro", WindowsBuild: "10.0.22631.4317"}
	if w, err := d.WindowsVulns(ctx, win); err != nil || len(w) == 0 {
		t.Errorf("MSRC: %v %v", w, err)
	}
	// A failed source is not due again for an hour, then it is.
	if d.due("kev") {
		t.Error("due right after a failure")
	}
	c.Add(Retry)
	if !d.due("kev") {
		t.Error("not due an hour after a failure")
	}
}

func TestRunSyncsWhatIsDue(t *testing.T) {
	f := newFeeds(t)
	c := &clock{t: testNow}
	cfg := f.config(c)
	cfg.NVD, cfg.MSRC = Off, Off
	d, err := Open(t.TempDir(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		d.Run(ctx)
		close(done)
	}()
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for i := 0; i < 500 && !ok(); i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if !ok() {
			t.Fatalf("Run did not %s: %+v", what, d.Status())
		}
	}
	waitFor("sync at start", func() bool { return statusOf(t, d, "kev").Synced != "" && statusOf(t, d, "epss").Synced != "" })
	// Want wakes Run to fetch a new release at once.
	d.Want(&model.Inventory{OS: "linux", DistroID: "ubuntu", VersionID: "22.04"})
	waitFor("fetch a wanted release", func() bool { return statusOf(t, d, "osv:Ubuntu:22.04:LTS").Synced != "" })
	cancel()
	<-done
	f.mu.Lock()
	kevHits := f.hits["/kev.json"]
	f.mu.Unlock()
	if kevHits != 1 {
		t.Errorf("the KEV catalog was fetched %d times in a day", kevHits)
	}
	// Nothing is due within the day; everything after it.
	if d.due("kev", "epss") {
		t.Error("due within the day")
	}
	c.Add(Fresh)
	if !d.due("kev") {
		t.Error("not due after a day")
	}
}

func TestLocations(t *testing.T) {
	for loc, want := range map[string]bool{
		"/srv/mirror": true, `C:\mirror`: true, "D:/mirror": true, `\\server\share`: true, "./m": true,
		"file:///srv/m": true, "file:///C:/m": true,
		"https://example.org/x": false, "http://127.0.0.1:1/": false, "off": false, "ftp://x": false,
	} {
		if _, got := isLocal(loc); got != want {
			t.Errorf("isLocal(%q) = %v", loc, got)
		}
	}
	if p, _ := isLocal("file:///C:/m"); p != filepath.FromSlash("C:/m") {
		t.Errorf("file:///C:/m is %q", p)
	}
	for _, bad := range []string{"ftp://x/y", "nothing", "https://"} {
		if checkURL(bad) == nil {
			t.Errorf("checkURL(%q) passed", bad)
		}
	}
	if got := redact("https://user:pw@mirror.example/osv"); strings.Contains(got, "pw") {
		t.Errorf("redact: %s", got)
	}
	c := &clock{t: testNow}
	d, _ := Open(t.TempDir(), Config{NVD: "ftp://mirror/nvd", KEV: Off, EPSS: Off, OSV: Off, MSRC: Off, Now: c.Now})
	if err := d.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "not an https address") {
		t.Errorf("ftp: %v", err)
	}
}

func TestDownloadSizeLimit(t *testing.T) {
	f := newFeeds(t)
	c := &clock{t: testNow}
	d, _ := Open(t.TempDir(), f.config(c))
	if _, err := d.fetchBytes(context.Background(), f.srv.URL+"/kev.json", 100, nil); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("got %v", err)
	}
}

func TestDamagedStateStartsAgain(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "vulndb"), 0o755)
	os.WriteFile(filepath.Join(dir, "vulndb", "state.json"), []byte("{not json"), 0o644)
	d, err := Open(dir, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Status()) != 4 {
		t.Errorf("status %+v", d.Status())
	}
}
