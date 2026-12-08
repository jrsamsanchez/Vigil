// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package vulndb

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Default addresses of the sources. Each can be replaced in Config by a
// mirror's address, by a folder or file on this machine (for a network with
// no internet), or by Off.
const (
	DefaultNVDURL  = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	DefaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	DefaultOSVURL  = "https://osv-vulnerabilities.storage.googleapis.com"
	DefaultMSRCURL = "https://api.msrc.microsoft.com/cvrf/v3.0"
)

// Off, as a source's address, turns the source off.
const Off = "off"

// How often sources sync: once a day, and an hour after a failed try.
const (
	Fresh = 24 * time.Hour
	Retry = time.Hour
)

// ErrNotSynced is returned by a query whose source has never synced (or is
// turned off): the database cannot answer yet. Callers may fall back to a
// live lookup.
var ErrNotSynced = errors.New("the vulnerability database has not synced this source yet")

// ErrNotCovered is returned when no source covers a host: a distribution
// OSV.dev has no advisories for, or a Windows product Microsoft's data
// could not be matched to. Nothing is guessed.
var ErrNotCovered = errors.New("no vulnerability source covers this system")

// Config says where each source syncs from. An empty address uses the
// default; a value may be an http(s) address, a local path (/srv/mirror,
// C:\mirror, file:///srv/mirror) or Off.
type Config struct {
	// NVD is the CVE API 2.0 address, or a folder (or file) of NVD JSON
	// 2.0 files: API pages or the nvdcve-2.0-*.json(.gz) data feeds.
	NVD string
	// NVDAPIKey raises the NVD's rate limit (0.7 s between requests
	// instead of 6.5 s). It is never sent to another server.
	NVDAPIKey string
	// NVDGap overrides the wait between NVD requests (tests).
	NVDGap time.Duration
	// KEV is CISA's catalog, or a local copy of the JSON file (or a
	// folder holding known_exploited_vulnerabilities.json).
	KEV string
	// EPSS is FIRST's daily CSV (gzipped or not), or a local copy (or a
	// folder holding epss_scores-current.csv.gz).
	EPSS string
	// OSV is the base of OSV.dev's bulk downloads (<base>/<Ecosystem>/all.zip),
	// or a folder holding <Ecosystem>/all.zip; on Windows, where a folder
	// name cannot hold ':', Debian_12/all.zip also works.
	OSV string
	// MSRC is Microsoft's CVRF API base (<base>/updates, <base>/cvrf/<id>),
	// or a folder holding updates.json and <id>.json for each document.
	MSRC string
	// MSRCMonths is how many months of Microsoft updates are kept
	// (default 36).
	MSRCMonths int
	// HTTP makes every request. The default has a 30 minute timeout.
	HTTP *http.Client
	// Log receives progress and errors (default: discarded).
	Log *slog.Logger
	// Now is the clock (tests).
	Now func() time.Time
}

// DB is the local vulnerability database. It is safe for concurrent use.
type DB struct {
	dir string
	cfg Config
	log *slog.Logger
	hc  *http.Client

	mu    sync.RWMutex
	state dbState

	// srcMu serializes syncs of one source.
	srcMu sync.Map // name -> *sync.Mutex

	nvd  nvdCache
	kev  kevData
	epss epssData
	osv  osvCache
	msrc msrcCache

	wake chan struct{}
}

var _ Querier = (*DB)(nil)

// dbState is what is kept of each source between runs.
type dbState struct {
	Sources map[string]*sourceState `json:"sources"`
	// Wanted are the distribution releases inventories have asked for.
	Wanted []Ecosystem `json:"wanted,omitempty"`
}

type sourceState struct {
	Synced   time.Time `json:"synced,omitzero"`
	Tried    time.Time `json:"tried,omitzero"`
	Error    string    `json:"error,omitempty"`
	Records  int       `json:"records"`
	Location string    `json:"location,omitempty"`
	// Since is where the NVD's next incremental sync starts.
	Since time.Time `json:"since,omitzero"`
	// Sig is a local copy's signature (file names, sizes and times), so
	// an unchanged copy is not read again.
	Sig string `json:"sig,omitempty"`
}

// Source names, as Status lists them.
const (
	srcNVD  = "nvd"
	srcKEV  = "kev"
	srcEPSS = "epss"
	srcMSRC = "microsoft"
)

// Open opens (or creates) the database in dir/vulndb. It reads only the
// small state file; sources load as they are first asked.
func Open(dir string, cfg Config) (*DB, error) {
	root := filepath.Join(dir, "vulndb")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("could not create the vulnerability database folder %s: %w", root, err)
	}
	if cfg.NVD == "" {
		cfg.NVD = DefaultNVDURL
	}
	if cfg.KEV == "" {
		cfg.KEV = DefaultKEVURL
	}
	if cfg.EPSS == "" {
		cfg.EPSS = DefaultEPSSURL
	}
	if cfg.OSV == "" {
		cfg.OSV = DefaultOSVURL
	}
	if cfg.MSRC == "" {
		cfg.MSRC = DefaultMSRCURL
	}
	if cfg.MSRCMonths <= 0 {
		cfg.MSRCMonths = 36
	}
	cfg.NVDAPIKey = strings.TrimSpace(cfg.NVDAPIKey)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	d := &DB{dir: root, cfg: cfg, log: cfg.Log, wake: make(chan struct{}, 1)}
	if d.log == nil {
		d.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	d.hc = cfg.HTTP
	if d.hc == nil {
		d.hc = &http.Client{Timeout: 30 * time.Minute}
	}
	// The NVD API key never follows a redirect to another server.
	hc := *d.hc
	inner := hc.CheckRedirect
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if !sameOrigin(via[0].URL, req.URL) {
			req.Header.Del(nvdKeyHeader)
		}
		if inner != nil {
			return inner(req, via)
		}
		return nil
	}
	d.hc = &hc
	d.state.Sources = map[string]*sourceState{}
	b, err := os.ReadFile(d.path("state.json"))
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &d.state); err != nil {
			d.log.Warn("the vulnerability database state is damaged; sources will sync again", "err", err)
			d.state = dbState{}
		}
		if d.state.Sources == nil {
			d.state.Sources = map[string]*sourceState{}
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("could not read %s: %w", d.path("state.json"), err)
	}
	return d, nil
}

func (d *DB) path(elem ...string) string {
	return filepath.Join(append([]string{d.dir}, elem...)...)
}

// src returns a source's state, creating it. d.mu must be held.
func (d *DB) src(name string) *sourceState {
	s := d.state.Sources[name]
	if s == nil {
		s = &sourceState{}
		d.state.Sources[name] = s
	}
	return s
}

// saveState writes the state file. d.mu must be held.
func (d *DB) saveState() error {
	b, err := json.MarshalIndent(d.state, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(d.path("state.json"), b)
}

// record stores the outcome of one source's sync. A failure keeps the
// last good copy (and its record count and time).
func (d *DB) record(name, loc string, records int, err error, mutate func(*sourceState)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.src(name)
	s.Tried = d.cfg.Now()
	s.Location = loc
	if err != nil {
		s.Error = err.Error()
		d.log.Warn("vulnerability source did not sync", "source", name, "err", err)
	} else {
		s.Error = ""
		s.Synced = s.Tried
		s.Records = records
		d.log.Info("vulnerability source synced", "source", name, "records", records)
	}
	if mutate != nil {
		mutate(s)
	}
	if err := d.saveState(); err != nil {
		d.log.Warn("could not save the vulnerability database state", "err", err)
	}
}

// stateOf returns a copy of a source's state.
func (d *DB) stateOf(name string) sourceState {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if s := d.state.Sources[name]; s != nil {
		return *s
	}
	return sourceState{}
}

// Status lists every source: the four feeds, Microsoft, and each
// distribution release an inventory has asked for.
func (d *DB) Status() []SourceStatus {
	d.mu.RLock()
	defer d.mu.RUnlock()
	locs := map[string]string{srcNVD: d.cfg.NVD, srcKEV: d.cfg.KEV, srcEPSS: d.cfg.EPSS, srcMSRC: d.cfg.MSRC}
	names := []string{srcNVD, srcKEV, srcEPSS, srcMSRC}
	for _, e := range d.state.Wanted {
		names = append(names, osvSource(e))
		locs[osvSource(e)] = d.cfg.OSV
	}
	out := make([]SourceStatus, 0, len(names))
	for _, n := range names {
		st := SourceStatus{Name: n, Location: redact(locs[n])}
		if s := d.state.Sources[n]; s != nil {
			st.Records, st.Error = s.Records, s.Error
			if !s.Synced.IsZero() {
				st.Synced = s.Synced.UTC().Format(time.RFC3339)
			}
		}
		if strings.EqualFold(locs[n], Off) {
			st.Error = "turned off"
		}
		out = append(out, st)
	}
	return out
}

// redact drops any user and password from an address.
func redact(loc string) string {
	if u, err := url.Parse(loc); err == nil && u.User != nil {
		u.User = nil
		return u.String()
	}
	return loc
}

// job is one source's sync.
type job struct {
	name string
	run  func(ctx context.Context) error
}

func (d *DB) jobs() []job {
	js := []job{
		{srcNVD, d.syncNVD},
		{srcKEV, d.syncKEV},
		{srcEPSS, d.syncEPSS},
		{srcMSRC, d.syncMSRC},
	}
	for feed, ecos := range d.wantedFeeds() {
		js = append(js, job{"osv-feed:" + feed, func(ctx context.Context) error { return d.syncOSV(ctx, feed, ecos) }})
	}
	return js
}

// Sync syncs every source now, each on its own: one that fails keeps its
// last good copy and records the error, which Status shows. The error
// returned joins every source's.
func (d *DB) Sync(ctx context.Context) error {
	return d.runJobs(ctx, d.jobs(), true)
}

// runJobs runs syncs at once, each source on its own. With wait false, a
// source already syncing is skipped instead of waited for.
func (d *DB) runJobs(ctx context.Context, js []job, wait bool) error {
	var wg sync.WaitGroup
	errs := make([]error, len(js))
	for i, j := range js {
		wg.Go(func() {
			m, _ := d.srcMu.LoadOrStore(j.name, &sync.Mutex{})
			mu := m.(*sync.Mutex)
			if wait {
				mu.Lock()
			} else if !mu.TryLock() {
				return
			}
			defer mu.Unlock()
			errs[i] = j.run(ctx)
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// due reports whether a source should sync: never synced, or synced more
// than a day ago, and not tried in the last hour after a failure.
func (d *DB) due(names ...string) bool {
	now := d.cfg.Now()
	for _, n := range names {
		s := d.stateOf(n)
		if s.Synced.IsZero() || now.Sub(s.Synced) >= Fresh {
			if s.Error == "" || s.Tried.IsZero() || now.Sub(s.Tried) >= Retry {
				return true
			}
		}
	}
	return false
}

// syncDue syncs the sources that are due.
func (d *DB) syncDue(ctx context.Context) error {
	var js []job
	for _, j := range d.jobs() {
		names := []string{j.name}
		if feed, ok := strings.CutPrefix(j.name, "osv-feed:"); ok {
			names = names[:0]
			for _, e := range d.wantedFeeds()[feed] {
				names = append(names, osvSource(e))
			}
		}
		if d.due(names...) {
			js = append(js, j)
		}
	}
	if len(js) == 0 {
		return nil
	}
	return d.runJobs(ctx, js, false)
}

// Run keeps the database fresh until ctx ends: it syncs what is older than
// a day at once, then checks every few minutes, so each source syncs daily
// and a failed one is tried again after an hour. Want wakes it to fetch a
// newly asked release.
func (d *DB) Run(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	// Each check runs on its own, so a long first NVD download does not
	// hold back a release Want asks for; a source already syncing is
	// skipped.
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		wg.Go(func() { _ = d.syncDue(ctx) })
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.wake:
		}
	}
}

// isLocal reports whether an address is a path on this machine (a path,
// or file:///path), for a network with no internet.
func isLocal(loc string) (string, bool) {
	if p, ok := strings.CutPrefix(loc, "file://"); ok {
		// file:///C:/mirror is C:/mirror on Windows.
		if len(p) > 3 && p[0] == '/' && p[2] == ':' {
			p = p[1:]
		}
		return filepath.FromSlash(p), true
	}
	if strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, `\`) || strings.HasPrefix(loc, "./") ||
		strings.HasPrefix(loc, "../") || (len(loc) > 2 && loc[1] == ':' && (loc[2] == '\\' || loc[2] == '/')) {
		return loc, true
	}
	return "", false
}

// checkURL refuses anything but an http(s) address or a local path.
func checkURL(loc string) error {
	u, err := url.Parse(loc)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("%q is not an https address, a local folder or %q", loc, Off)
	}
	return nil
}

// hostOf names an address's host for messages.
func hostOf(loc string) string {
	if u, err := url.Parse(loc); err == nil && u.Host != "" {
		return u.Host
	}
	return loc
}

// get fetches an address, refusing more than limit bytes. The caller
// closes the body.
func (d *DB) get(ctx context.Context, src string, hdr map[string]string) (*http.Response, error) {
	if err := checkURL(src); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Vigil vulnerability scanner")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := d.hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s answered %s", hostOf(src), resp.Status)
	}
	return resp, nil
}

// errTooLarge says a download passed its limit.
func errTooLarge(limit int64) error {
	if limit >= 1<<20 {
		return fmt.Errorf("it is larger than %d MB", limit>>20)
	}
	return fmt.Errorf("it is larger than %d KB", limit>>10)
}

// fetchBytes reads an address or a local file into memory, at most limit
// bytes.
func (d *DB) fetchBytes(ctx context.Context, src string, limit int64, hdr map[string]string) ([]byte, error) {
	var r io.ReadCloser
	if p, ok := isLocal(src); ok {
		fh, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		r = fh
	} else {
		resp, err := d.get(ctx, src, hdr)
		if err != nil {
			return nil, err
		}
		if resp.ContentLength > limit {
			resp.Body.Close()
			return nil, errTooLarge(limit)
		}
		r = resp.Body
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errTooLarge(limit)
	}
	return b, nil
}

// localFile resolves a local address that may be a file or a folder
// holding the file name given.
func localFile(p, name string) string {
	if fi, err := os.Stat(p); err == nil && fi.IsDir() {
		return filepath.Join(p, name)
	}
	return p
}

// fileSig is a file's or folder's signature: names, sizes and times.
func fileSig(paths ...string) string {
	var parts []string
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil {
			parts = append(parts, fmt.Sprintf("%s|%d|%d", filepath.Base(p), fi.Size(), fi.ModTime().UnixNano()))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

// writeFileAtomic writes a file through a temporary file and a rename,
// so a reader never sees half of it.
func writeFileAtomic(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

// writeGzJSON stores v as gzipped JSON, atomically.
func writeGzJSON(path string, v any) error {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(v); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return writeFileAtomic(path, buf.Bytes())
}

// readGzJSON loads gzipped JSON written by writeGzJSON, reading at most
// limit bytes once inflated.
func readGzJSON(path string, v any, limit int64) error {
	fh, err := os.Open(path)
	if err != nil {
		return err
	}
	defer fh.Close()
	zr, err := gzip.NewReader(fh)
	if err != nil {
		return fmt.Errorf("%s is damaged: %w", path, err)
	}
	defer zr.Close()
	if err := json.NewDecoder(io.LimitReader(zr, limit)).Decode(v); err != nil {
		return fmt.Errorf("%s is damaged: %w", path, err)
	}
	return nil
}

// sameOrigin reports whether two URLs share scheme, host and port.
func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

// short cuts s to at most n bytes, on a character boundary.
func short(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && (s[n]&0xC0) == 0x80 {
		n--
	}
	return s[:n]
}

// truncate cuts a description to n bytes with an ellipsis, as intel does.
func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return short(s, n) + "…"
}
