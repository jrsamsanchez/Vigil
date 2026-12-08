// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package vulndb

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testNow is the tests' clock: the fixtures' MSRC documents are within
// 36 months of it.
var testNow = time.Date(2024, 12, 1, 12, 0, 0, 0, time.UTC)

// clock is a settable clock for a test.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func readFixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func gz(t testing.TB, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(b)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// osvZip zips the fixture records of one bulk download, one file each.
func osvZip(t testing.TB, feed string) []byte {
	t.Helper()
	var all map[string][]json.RawMessage
	if err := json.Unmarshal(readFixture(t, "osv.json"), &all); err != nil {
		t.Fatal(err)
	}
	recs, ok := all[feed]
	if !ok {
		t.Fatalf("no fixture records for %s", feed)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i, r := range recs {
		w, err := zw.Create(fmt.Sprintf("REC-%d.json", i))
		if err != nil {
			t.Fatal(err)
		}
		w.Write(r)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// nvdPaged serves a fixture's CVEs two a page, as the API pages them.
func nvdPaged(t testing.TB, fixture []byte, start int) []byte {
	t.Helper()
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(fixture, &doc); err != nil {
		t.Fatal(err)
	}
	var vulns []json.RawMessage
	json.Unmarshal(doc["vulnerabilities"], &vulns)
	end := min(start+2, len(vulns))
	if start > len(vulns) {
		start = len(vulns)
	}
	page, _ := json.Marshal(vulns[start:end])
	doc["vulnerabilities"] = page
	doc["totalResults"], _ = json.Marshal(len(vulns))
	doc["startIndex"], _ = json.Marshal(start)
	doc["resultsPerPage"], _ = json.Marshal(end - start)
	b, _ := json.Marshal(doc)
	return b
}

// feeds is a fake of every source.
type feeds struct {
	t   testing.TB
	srv *httptest.Server

	// fail makes a path prefix answer 500.
	fail sync.Map
	// incremental is what the NVD answers for a date window.
	incremental atomic.Value // []byte
	mu          sync.Mutex
	nvdQueries  []url.Values
	nvdKeys     []string
	hits        map[string]int
}

func newFeeds(t testing.TB) *feeds {
	f := &feeds{t: t, hits: map[string]int{}}
	f.incremental.Store([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
	full := readFixture(t, "nvd-full.json")
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.hits[r.URL.Path]++
		f.mu.Unlock()
		failed := false
		f.fail.Range(func(k, _ any) bool {
			if strings.HasPrefix(r.URL.Path, k.(string)) {
				failed = true
			}
			return !failed
		})
		if failed {
			http.Error(w, "broken for the test", http.StatusInternalServerError)
			return
		}
		switch p := r.URL.Path; {
		case p == "/nvd":
			q := r.URL.Query()
			f.mu.Lock()
			f.nvdQueries = append(f.nvdQueries, q)
			f.nvdKeys = append(f.nvdKeys, r.Header.Get("apiKey"))
			f.mu.Unlock()
			if q.Get("lastModStartDate") != "" {
				start, _ := strconv.Atoi(q.Get("startIndex"))
				w.Write(nvdPaged(t, f.incremental.Load().([]byte), start))
				return
			}
			start, _ := strconv.Atoi(q.Get("startIndex"))
			w.Write(nvdPaged(t, full, start))
		case p == "/kev.json":
			w.Write(readFixture(t, "kev.json"))
		case p == "/epss.csv.gz":
			w.Write(gz(t, readFixture(t, "epss.csv")))
		case strings.HasPrefix(p, "/osv/") && strings.HasSuffix(p, "/all.zip"):
			feed := strings.TrimSuffix(strings.TrimPrefix(p, "/osv/"), "/all.zip")
			var all map[string]json.RawMessage
			json.Unmarshal(readFixture(t, "osv.json"), &all)
			if _, ok := all[feed]; !ok {
				http.NotFound(w, r)
				return
			}
			w.Write(osvZip(t, feed))
		case p == "/msrc/updates":
			if r.Header.Get("Accept") != "application/json" {
				t.Errorf("MSRC asked without Accept: application/json")
			}
			w.Write(readFixture(t, "msrc/updates.json"))
		case strings.HasPrefix(p, "/msrc/cvrf/"):
			b, err := os.ReadFile(filepath.Join("testdata", "msrc", strings.TrimPrefix(p, "/msrc/cvrf/")+".json"))
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Write(b)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *feeds) config(c *clock) Config {
	return Config{
		NVD:       f.srv.URL + "/nvd",
		NVDAPIKey: "test-key",
		NVDGap:    time.Millisecond,
		KEV:       f.srv.URL + "/kev.json",
		EPSS:      f.srv.URL + "/epss.csv.gz",
		OSV:       f.srv.URL + "/osv",
		MSRC:      f.srv.URL + "/msrc",
		HTTP:      f.srv.Client(),
		Now:       c.Now,
	}
}

func (f *feeds) queries() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]url.Values(nil), f.nvdQueries...)
}

func (f *feeds) resetQueries() {
	f.mu.Lock()
	f.nvdQueries, f.nvdKeys = nil, nil
	f.mu.Unlock()
}

func statusOf(t testing.TB, d *DB, name string) SourceStatus {
	t.Helper()
	for _, s := range d.Status() {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no status for %s in %+v", name, d.Status())
	return SourceStatus{}
}
