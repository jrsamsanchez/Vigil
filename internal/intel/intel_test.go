// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestNVDProductMatchesVersionRanges(t *testing.T) {
	body, err := os.ReadFile("testdata/nvd-openssh.json")
	if err != nil {
		t.Fatal(err)
	}
	var gotQuery, gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery, gotKey = r.URL.RawQuery, r.Header.Get("apiKey")
		w.Write(body)
	}))
	defer srv.Close()
	n := NewNVD(srv.URL, "test-key")
	n.Gap = time.Millisecond
	cves, err := n.Product(context.Background(), "a", "openbsd", "openssh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotQuery, "virtualMatchString=cpe%3A2.3%3Aa%3Aopenbsd%3Aopenssh") || gotKey != "test-key" {
		t.Fatalf("query %q key %q", gotQuery, gotKey)
	}
	if len(cves) != 1 || cves[0].ID != "CVE-2024-6387" || cves[0].CVSS != 8.1 {
		t.Fatalf("got %+v; the rejected CVE must be left out", cves)
	}
	for v, want := range map[string]bool{"8.9p1": true, "8.5": true, "9.7p1": true, "9.8p1": false, "8.4p1": false, "4.3": true} {
		if got := cves[0].Applies(v); got != want {
			t.Errorf("OpenSSH %s: applies=%v, want %v", v, got, want)
		}
	}
}

func TestNVDUnknownProduct(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	n := NewNVD(srv.URL, "")
	n.Gap = time.Millisecond
	cves, err := n.Product(context.Background(), "a", "nobody", "nothing")
	if err != nil || len(cves) != 0 {
		t.Fatalf("got %v, %v", cves, err)
	}
}

func TestKEVAndEPSS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev.json":
			w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2021-41773","dueDate":"2021-11-17","knownRansomwareCampaignUse":"Known"}]}`))
		case "/epss":
			if r.URL.Query().Get("cve") != "CVE-2021-41773,CVE-2024-6387" {
				t.Errorf("EPSS query %q", r.URL.RawQuery)
			}
			w.Write([]byte(`{"status":"OK","data":[{"cve":"CVE-2021-41773","epss":"0.944","percentile":"0.999"},{"cve":"CVE-2024-6387","epss":"0.37","percentile":"0.97"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cache, err := NewCache(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	kev, err := LoadKEV(context.Background(), srv.Client(), cache, srv.URL+"/kev.json")
	if err != nil || kev["CVE-2021-41773"].DueDate != "2021-11-17" {
		t.Fatalf("KEV: %v %+v", err, kev)
	}
	scores, err := LoadEPSS(context.Background(), srv.Client(), cache, srv.URL+"/epss", []string{"CVE-2021-41773", "CVE-2024-6387"})
	if err != nil || scores["CVE-2021-41773"].EPSS != 0.944 || scores["CVE-2024-6387"].Percentile != 0.97 {
		t.Fatalf("EPSS: %v %+v", err, scores)
	}
	// Second call comes from the cache: the server would fail the query check otherwise.
	srv.Close()
	if s, err := LoadEPSS(context.Background(), http.DefaultClient, cache, "http://127.0.0.1:1/epss", []string{"CVE-2024-6387"}); err != nil || s["CVE-2024-6387"].EPSS != 0.37 {
		t.Fatalf("cached EPSS: %v %+v", err, s)
	}
}

func FuzzParseCPE(f *testing.F) {
	for _, s := range []string{"cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*", "cpe:/a:apache:http_server:2.4.49", "cpe:2.3:a:x\\:y:z", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c, ok := ParseCPE(s)
		if !ok {
			return
		}
		if c.Vendor == "" || c.Product == "" {
			t.Fatalf("%q parsed without vendor or product", s)
		}
		_ = c.String()
		_ = c.FullVersion()
	})
}

func FuzzCompareVersions(f *testing.F) {
	f.Add("8.9p1", "9.8")
	f.Add("1.0rc1", "1.0")
	f.Fuzz(func(t *testing.T, a, b string) {
		if x, y := compareVersions(a, b), compareVersions(b, a); x != -y {
			t.Fatalf("compare(%q,%q)=%d but compare(%q,%q)=%d", a, b, x, b, a, y)
		}
	})
}

// Regressions from review: version ranges that put real releases on the
// wrong side of a bound.
func TestCriterionEdgeCases(t *testing.T) {
	for _, c := range []struct {
		name    string
		crit    Criterion
		version string
		want    bool
	}{
		// OpenSSH 9.7p1 is the 9.7 release: "up to and including 9.7" covers it.
		{"p1 within inclusive end", Criterion{EndIncl: "9.7"}, "9.7p1", true},
		{"p2 within inclusive end", Criterion{EndIncl: "9.7"}, "9.7p2", true},
		{"next release past inclusive end", Criterion{EndIncl: "9.7"}, "9.8p1", false},
		{"p1 not past exclusive start", Criterion{StartExcl: "9.7"}, "9.7p1", false},
		{"p1 at inclusive start", Criterion{StartIncl: "9.7", EndExcl: "9.8"}, "9.7p1", true},
		{"p1 at exclusive end", Criterion{EndExcl: "9.8"}, "9.8p1", false},
		// A version that is not a number matches nothing.
		{"for_Windows upper bound only", Criterion{EndExcl: "9.8"}, "for_Windows_9.5", false},
		{"word version", Criterion{EndIncl: "2.0"}, "custom", false},
		// ProFTPD 1.3.5a is a release after 1.3.5, not a pre-release.
		{"letter release past exclusive end", Criterion{EndExcl: "1.3.5"}, "1.3.5a", false},
		{"letter release in later range", Criterion{StartExcl: "1.3.5", EndExcl: "1.3.6"}, "1.3.5a", true},
		{"letter release past inclusive end", Criterion{EndIncl: "1.3.5"}, "1.3.5a", false},
		{"alpha before release", Criterion{EndExcl: "1.0"}, "1.0a1", true},
		{"beta before release", Criterion{EndExcl: "2.0"}, "2.0b3", true},
		{"rc before release", Criterion{EndExcl: "1.0"}, "1.0rc1", true},
	} {
		if got := c.crit.Matches(c.version); got != c.want {
			t.Errorf("%s: %+v matches %q = %v, want %v", c.name, c.crit, c.version, got, c.want)
		}
	}
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.3.5a", "1.3.5", 1},
		{"1.3.5a", "1.3.5b", -1},
		{"1.3.5a", "1.3.6", -1},
		{"1.0a1", "1.0", -1},
		{"1.0b2", "1.0a1", 1},
	} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// Regression: KEV and EPSS answers were read without a size limit.
func TestFeedsAreBounded(t *testing.T) {
	old := maxFeedBody
	maxFeedBody = 1 << 10
	defer func() { maxFeedBody = old }()
	big := `{"vulnerabilities":[` + strings.Repeat(`{"cveID":"CVE-2024-0001"},`, 200) + `{"cveID":"CVE-2024-0002"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(big))
	}))
	defer srv.Close()
	if _, err := LoadKEV(context.Background(), srv.Client(), nil, srv.URL); err == nil {
		t.Fatal("an oversized KEV answer was read whole")
	}
}

// Regression: the intel cache folder was created world-readable.
func TestCacheFolderIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	dir := filepath.Join(t.TempDir(), "cache")
	if _, err := NewCache(dir); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("cache folder mode %v, want 0700", st.Mode().Perm())
	}
}
