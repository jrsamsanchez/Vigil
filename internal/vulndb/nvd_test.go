// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package vulndb

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jrsamsanchez/vigil/internal/intel"
)

// products the fixtures name, and one they name only as not vulnerable.
var testProducts = [][3]string{
	{"a", "openbsd", "openssh"},
	{"a", "OpenBSD", "OpenSSH"},
	{"a", "apache", "log4j"},
	{"a", "f5", "nginx"},
	{"o", "linux", "linux_kernel"},
	{"a", "nobody", "nothing"},
}

// liveAnswer is what intel.NVD.Product answers from the same data,
// sorted by ID as ProductCVEs sorts.
func liveAnswer(t *testing.T, fixture []byte, part, vendor, product string) []intel.CVE {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(fixture) }))
	defer srv.Close()
	n := intel.NewNVD(srv.URL, "")
	n.Gap = time.Millisecond
	cves, err := n.Product(context.Background(), part, vendor, product)
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(cves, func(i, j int) bool { return cves[i].ID < cves[j].ID })
	return cves
}

func sameCVEs(t *testing.T, what string, got, want []intel.CVE) {
	t.Helper()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s:\n got %+v\nwant %+v", what, got, want)
	}
}

func TestNVDFullThenIncremental(t *testing.T) {
	f := newFeeds(t)
	c := &clock{t: testNow}
	cfg := f.config(c)
	cfg.KEV, cfg.EPSS, cfg.OSV, cfg.MSRC = Off, Off, Off, Off
	d, err := Open(t.TempDir(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := d.ProductCVEs(ctx, "a", "openbsd", "openssh"); !errors.Is(err, ErrNotSynced) {
		t.Fatalf("before a sync: %v, want ErrNotSynced", err)
	}
	if err := d.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// Three pages of two. (The clock stands still, so there is no window
	// to catch up on yet.)
	qs := f.queries()
	var starts []string
	for _, q := range qs {
		if q.Get("lastModStartDate") == "" {
			starts = append(starts, q.Get("startIndex"))
			if q.Get("resultsPerPage") != "2000" {
				t.Errorf("page size %q", q.Get("resultsPerPage"))
			}
		}
	}
	if strings.Join(starts, ",") != "0,2,4" {
		t.Errorf("full download pages started at %v", starts)
	}
	for _, k := range f.nvdKeys {
		if k != "test-key" {
			t.Errorf("API key %q", k)
		}
	}
	full := readFixture(t, "nvd-full.json")
	for _, p := range testProducts {
		got, err := d.ProductCVEs(ctx, p[0], p[1], p[2])
		if err != nil {
			t.Fatal(err)
		}
		sameCVEs(t, strings.Join(p[:], ":"), got, liveAnswer(t, full, p[0], p[1], p[2]))
	}
	ssh, _ := d.ProductCVEs(ctx, "a", "openbsd", "openssh")
	if len(ssh) != 2 || ssh[0].ID != "CVE-2023-38408" || ssh[0].CVSS != 9.8 || ssh[0].KEVAdded != "2024-02-01" || !ssh[1].Applies("9.7p1") || ssh[1].Applies("9.8p1") {
		t.Fatalf("openssh: %+v", ssh)
	}
	if st := statusOf(t, d, "nvd"); st.Records != 4 || st.Error != "" || st.Synced == "" {
		t.Fatalf("status %+v", st)
	}

	// A day later: one CVE changed, one rejected, one new, one moved to
	// another product.
	f.incremental.Store(readFixture(t, "nvd-incremental.json"))
	f.resetQueries()
	c.Add(24 * time.Hour)
	if err := d.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	for _, q := range f.queries() {
		if q.Get("lastModStartDate") == "" {
			t.Fatalf("a second sync downloaded everything again: %v", q)
		}
		if q.Get("lastModStartDate") != "2024-12-01T11:59:00.000+00:00" {
			t.Errorf("window starts %s", q.Get("lastModStartDate"))
		}
	}
	ids := func(p ...string) string {
		cves, err := d.ProductCVEs(ctx, p[0], p[1], p[2])
		if err != nil {
			t.Fatal(err)
		}
		var s []string
		for _, c := range cves {
			s = append(s, c.ID)
		}
		return strings.Join(s, ",")
	}
	if got := ids("a", "openbsd", "openssh"); got != "CVE-2023-38408,CVE-2024-6387,CVE-2025-0001" {
		t.Errorf("openssh after the update: %s", got)
	}
	if got := ids("a", "apache", "log4j"); got != "" {
		t.Errorf("a rejected CVE stayed: %s", got)
	}
	if got := ids("a", "f5", "nginx"); got != "" {
		t.Errorf("a CVE that moved stayed: %s", got)
	}
	if got := ids("a", "nginx", "nginx"); got != "CVE-2022-41741" {
		t.Errorf("nginx:nginx: %s", got)
	}
	ssh, _ = d.ProductCVEs(ctx, "a", "openbsd", "openssh")
	if ssh[1].KEVAdded != "2024-12-01" || len(ssh[1].Criteria) != 1 || !strings.HasSuffix(ssh[1].Description, "Updated.") {
		t.Errorf("updated CVE: %+v", ssh[1])
	}
	if ssh[2].Severity != "unknown" || !ssh[2].Applies("9.9") {
		t.Errorf("new CVE: %+v", ssh[2])
	}
	if st := statusOf(t, d, "nvd"); st.Records != 4 {
		t.Errorf("records %d", st.Records)
	}

	// The same database, opened again, answers from the disk.
	d2, err := Open(filepath.Dir(d.dir), cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := d2.ProductCVEs(ctx, "a", "nginx", "nginx")
	if err != nil || len(got) != 1 {
		t.Fatalf("reopened: %v %v", got, err)
	}
}

func TestNVDIncrementalWindows(t *testing.T) {
	f := newFeeds(t)
	c := &clock{t: testNow}
	d, err := Open(t.TempDir(), f.config(c))
	if err != nil {
		t.Fatal(err)
	}
	since := testNow.Add(-300 * 24 * time.Hour)
	if _, err := d.nvdIncremental(context.Background(), d.cfg.NVD, since, testNow); err != nil {
		t.Fatal(err)
	}
	qs := f.queries()
	if len(qs) != 3 {
		t.Fatalf("%d requests for 300 days, want 3 windows", len(qs))
	}
	for _, q := range qs {
		from, err1 := time.Parse("2006-01-02T15:04:05.000-07:00", q.Get("lastModStartDate"))
		to, err2 := time.Parse("2006-01-02T15:04:05.000-07:00", q.Get("lastModEndDate"))
		if err1 != nil || err2 != nil || to.Sub(from) > nvdWindow || !to.After(from) {
			t.Errorf("window %v - %v (%v %v)", from, to, err1, err2)
		}
	}
}

func TestNVDResumesAnInterruptedDownload(t *testing.T) {
	f := newFeeds(t)
	c := &clock{t: testNow}
	cfg := f.config(c)
	cfg.KEV, cfg.EPSS, cfg.OSV, cfg.MSRC = Off, Off, Off, Off
	d, err := Open(t.TempDir(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The second page fails every time.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("startIndex") == "2" {
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		f.srv.Config.Handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	d.cfg.NVD = srv.URL + "/nvd"
	if err := d.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("got %v, want the 429", err)
	}
	if st := statusOf(t, d, "nvd"); st.Error == "" || st.Synced != "" {
		t.Fatalf("status %+v", st)
	}
	// Then it works, and starts where it stopped.
	f.resetQueries()
	d.cfg.NVD = f.srv.URL + "/nvd"
	// A different address starts again; point the progress at it.
	b, _ := os.ReadFile(d.path("nvd", "staging", "progress.json"))
	os.WriteFile(d.path("nvd", "staging", "progress.json"), []byte(strings.Replace(string(b), srv.URL, f.srv.URL, 1)), 0o644)
	if err := d.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if q := f.queries(); q[0].Get("startIndex") != "2" {
		t.Errorf("resumed at %s", q[0].Get("startIndex"))
	}
	got, _ := d.ProductCVEs(context.Background(), "a", "openbsd", "openssh")
	if len(got) != 2 {
		t.Errorf("after resuming: %+v", got)
	}
}

func TestNVDRefusedKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusForbidden)
	}))
	defer srv.Close()
	c := &clock{t: testNow}
	d, _ := Open(t.TempDir(), Config{NVD: srv.URL, NVDAPIKey: "bad", NVDGap: time.Millisecond, KEV: Off, EPSS: Off, OSV: Off, MSRC: Off, Now: c.Now})
	err := d.Sync(context.Background())
	if err == nil || !strings.Contains(err.Error(), "refused the API key") {
		t.Fatalf("got %v", err)
	}
}

func TestNVDKeyNotSentOnRedirect(t *testing.T) {
	var got string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("apiKey")
		w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/x", http.StatusFound)
	}))
	defer srv.Close()
	c := &clock{t: testNow}
	d, _ := Open(t.TempDir(), Config{NVD: srv.URL, NVDAPIKey: "secret", NVDGap: time.Millisecond, KEV: Off, EPSS: Off, OSV: Off, MSRC: Off, Now: c.Now})
	if err := d.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("the API key followed a redirect to another server: %q", got)
	}
}

func TestParseNVDStreamsAndSkipsUnknown(t *testing.T) {
	var ids []string
	total, seen, err := parseNVD(strings.NewReader(`{"format":"NVD_CVE","extra":{"a":[1,2,{"b":null}]},"totalResults":3,
		"vulnerabilities":[{"cve":{"id":"CVE-1"}},{"cve":{}},{"cve":{"id":"CVE-2","vulnStatus":"Rejected"}}],"timestamp":"x"}`),
		func(it nvdItem) error {
			ids = append(ids, it.ID+map[bool]string{true: "(rejected)"}[it.Rejected])
			return nil
		})
	if err != nil || total != 3 || seen != 3 || strings.Join(ids, ",") != "CVE-1,CVE-2(rejected)" {
		t.Fatalf("%d %d %v %v", total, seen, ids, err)
	}
	for _, bad := range []string{``, `[]`, `{"vulnerabilities":{}}`, `{"vulnerabilities":[{"cve":"x"}]}`, `{"totalResults":"x"}`, `{"a":1`} {
		if _, _, err := parseNVD(strings.NewReader(bad), func(nvdItem) error { return nil }); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}
