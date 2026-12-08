// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package vulndb

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jrsamsanchez/vigil/internal/intel"
)

// The NVD is kept as 256 shards, each a gzipped JSON file holding the
// products whose key (part:vendor:product) hashes to it, with the CVEs that
// name them. A lookup reads one shard; at most nvdCacheShards stay in
// memory. The first sync downloads every CVE, 2000 a page, into staging
// files (so an interrupted download resumes where it stopped), then builds
// the shards; later syncs ask only for CVEs changed since the last one, by
// date window, so nothing about scanned hosts is ever sent.

const (
	nvdShards      = 256
	nvdCacheShards = 48
	nvdPage        = 2000
	// The NVD allows a lastModified window of at most 120 days.
	nvdWindow  = 120 * 24 * time.Hour
	maxNVDBody = 96 << 20
	// maxNVDFile caps one local NVD file once inflated (a yearly feed).
	maxNVDFile = 2 << 30
	maxShard   = 1 << 30
	maxDescLen = 400
	// maxNVDChanges caps one incremental sync's changed CVEs held in
	// memory; beyond it the database downloads everything again.
	maxNVDChanges = 200000
	nvdKeyHeader  = "apiKey"
)

// cveMeta is what a shard keeps of a CVE, once for all its products.
type cveMeta struct {
	Desc string  `json:"d,omitempty"`
	CVSS float64 `json:"s,omitempty"`
	Ver  string  `json:"v,omitempty"`
	Sev  string  `json:"sv,omitempty"`
	Pub  string  `json:"p,omitempty"`
	KEV  string  `json:"k,omitempty"`
}

// shardRef is one CVE's criteria for one product.
type shardRef struct {
	ID string            `json:"id"`
	C  []intel.Criterion `json:"c"`
}

type nvdShard struct {
	CVEs     map[string]cveMeta    `json:"cves"`
	Products map[string][]shardRef `json:"products"`
}

func newShard() *nvdShard {
	return &nvdShard{CVEs: map[string]cveMeta{}, Products: map[string][]shardRef{}}
}

// nvdItem is one CVE as read from the NVD, with the criteria of each
// product it names.
type nvdItem struct {
	ID       string
	Rejected bool
	Meta     cveMeta
	Keys     []string // products, in the order named
	Products map[string][]intel.Criterion
}

type nvdCache struct {
	mu     sync.Mutex
	shards map[int]*nvdShard
	order  []int
	// gap pacing.
	last time.Time
}

func shardOf(key string) int {
	h := fnv.New32a()
	h.Write([]byte(key))
	return int(h.Sum32() % nvdShards)
}

func (d *DB) shardPath(dir string, n int) string {
	return filepath.Join(dir, fmt.Sprintf("%02x.json.gz", n))
}

func (d *DB) shardsDir() string { return d.path("nvd", "shards") }

// ProductCVEs returns every CVE whose vulnerable configurations name the
// product, with only that product's version criteria, as intel.NVD.Product
// does, sorted by CVE ID. It reads the local copy only.
func (d *DB) ProductCVEs(ctx context.Context, part, vendor, product string) ([]intel.CVE, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d.stateOf(srcNVD).Synced.IsZero() {
		return nil, fmt.Errorf("%w (NVD)", ErrNotSynced)
	}
	key := part + ":" + strings.ToLower(vendor) + ":" + strings.ToLower(product)
	sh, err := d.loadShard(shardOf(key))
	if err != nil {
		return nil, err
	}
	refs := sh.Products[key]
	out := make([]intel.CVE, 0, len(refs))
	for _, r := range refs {
		m := sh.CVEs[r.ID]
		out = append(out, intel.CVE{ID: r.ID, Description: m.Desc, CVSS: m.CVSS, CVSSVersion: m.Ver, Severity: m.Sev,
			Published: m.Pub, KEVAdded: m.KEV, Criteria: append([]intel.Criterion(nil), r.C...)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// loadShard returns a shard from the cache or the disk. A missing shard
// is empty.
func (d *DB) loadShard(n int) (*nvdShard, error) {
	c := &d.nvd
	c.mu.Lock()
	defer c.mu.Unlock()
	if sh := c.shards[n]; sh != nil {
		return sh, nil
	}
	sh := newShard()
	if err := readGzJSON(d.shardPath(d.shardsDir(), n), sh, maxShard); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if c.shards == nil {
		c.shards = map[int]*nvdShard{}
	}
	if len(c.order) >= nvdCacheShards {
		delete(c.shards, c.order[0])
		c.order = c.order[1:]
	}
	c.shards[n] = sh
	c.order = append(c.order, n)
	return sh, nil
}

// dropShards empties the shard cache after the shards change.
func (d *DB) dropShards() {
	d.nvd.mu.Lock()
	d.nvd.shards, d.nvd.order = nil, nil
	d.nvd.mu.Unlock()
}

// syncNVD brings the NVD copy up to date: a full download the first
// time, then only what changed.
func (d *DB) syncNVD(ctx context.Context) error {
	loc := d.cfg.NVD
	if strings.EqualFold(loc, Off) {
		return nil
	}
	var records int
	var err error
	var mutate func(*sourceState)
	if p, ok := isLocal(loc); ok {
		records, mutate, err = d.nvdLocal(ctx, p)
	} else {
		records, mutate, err = d.nvdRemote(ctx, loc)
	}
	if err != nil {
		err = fmt.Errorf("could not sync the National Vulnerability Database from %s: %w", redact(loc), err)
	}
	d.record(srcNVD, loc, records, err, mutate)
	return err
}

// nvdRemote syncs from the CVE API.
func (d *DB) nvdRemote(ctx context.Context, base string) (int, func(*sourceState), error) {
	st := d.stateOf(srcNVD)
	_, statErr := os.Stat(d.shardsDir())
	if st.Since.IsZero() || st.Location != base || statErr != nil {
		started, n, err := d.nvdFull(ctx, base)
		if err != nil {
			return 0, nil, err
		}
		st.Since = started
		// Record the full download at once, so a failed catch-up
		// does not lose it.
		d.record(srcNVD, base, n, nil, func(s *sourceState) { s.Since = started })
	}
	until := d.cfg.Now().UTC()
	n, err := d.nvdIncremental(ctx, base, st.Since, until)
	if err != nil {
		return 0, nil, err
	}
	// Overlap by a little: an update stored at the window's edge is
	// read again, which is harmless.
	since := until.Add(-time.Minute)
	return n, func(s *sourceState) { s.Since = since; s.Sig = "" }, nil
}

// nvdProgress is how far a full download got.
type nvdProgress struct {
	Location string    `json:"location"`
	Started  time.Time `json:"started"`
	Next     int       `json:"next"`
}

// nvdFull downloads every CVE into staging files, then builds the
// shards. It resumes an interrupted download from the same address.
func (d *DB) nvdFull(ctx context.Context, base string) (time.Time, int, error) {
	staging := d.path("nvd", "staging")
	var prog nvdProgress
	if b, err := os.ReadFile(filepath.Join(staging, "progress.json")); err == nil {
		_ = json.Unmarshal(b, &prog)
	}
	if prog.Location != base || prog.Started.IsZero() {
		os.RemoveAll(staging)
		prog = nvdProgress{Location: base, Started: d.cfg.Now().UTC()}
	} else {
		d.log.Info("resuming the NVD download", "from", prog.Next)
	}
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return time.Time{}, 0, err
	}
	for {
		q := url.Values{}
		q.Set("resultsPerPage", strconv.Itoa(nvdPage))
		q.Set("startIndex", strconv.Itoa(prog.Next))
		var items []nvdItem
		total, seen, err := d.nvdPage(ctx, base, q, func(it nvdItem) error {
			items = append(items, it)
			return nil
		})
		if err != nil {
			return time.Time{}, 0, err
		}
		if err := stage(staging, items); err != nil {
			return time.Time{}, 0, fmt.Errorf("could not store the download: %w", err)
		}
		prog.Next += seen
		b, _ := json.Marshal(prog)
		if err := writeFileAtomic(filepath.Join(staging, "progress.json"), b); err != nil {
			return time.Time{}, 0, err
		}
		d.log.Info("NVD download", "read", prog.Next, "of", total)
		if seen == 0 || prog.Next >= total {
			break
		}
	}
	n, err := d.buildShards(staging)
	if err != nil {
		return time.Time{}, 0, err
	}
	os.RemoveAll(staging)
	return prog.Started, n, nil
}

// stagedLine is one product's CVE in a staging file.
type stagedLine struct {
	K string            `json:"k"`
	I string            `json:"i"`
	M cveMeta           `json:"m"`
	C []intel.Criterion `json:"c"`
}

// stage appends items to the staging file of each shard.
func stage(dir string, items []nvdItem) error {
	byShard := map[int][]stagedLine{}
	for _, it := range items {
		if it.Rejected {
			continue
		}
		for _, k := range it.Keys {
			n := shardOf(k)
			byShard[n] = append(byShard[n], stagedLine{K: k, I: it.ID, M: it.Meta, C: it.Products[k]})
		}
	}
	for n, lines := range byShard {
		fh, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf("%02x.jsonl", n)), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		w := bufio.NewWriter(fh)
		enc := json.NewEncoder(w)
		for _, l := range lines {
			if err := enc.Encode(l); err != nil {
				fh.Close()
				return err
			}
		}
		if err := w.Flush(); err != nil {
			fh.Close()
			return err
		}
		if err := fh.Close(); err != nil {
			return err
		}
	}
	return nil
}

// buildShards turns staging files into a new set of shards and swaps it
// in. It returns how many CVEs the shards hold.
func (d *DB) buildShards(staging string) (int, error) {
	next := d.path("nvd", "shards.new")
	os.RemoveAll(next)
	if err := os.MkdirAll(next, 0o755); err != nil {
		return 0, err
	}
	ids := map[string]struct{}{}
	for n := range nvdShards {
		sh := newShard()
		fh, err := os.Open(filepath.Join(staging, fmt.Sprintf("%02x.jsonl", n)))
		if err == nil {
			dec := json.NewDecoder(bufio.NewReader(fh))
			for {
				var l stagedLine
				if err := dec.Decode(&l); err != nil {
					// io.EOF, or a line cut short by a crash: the rest
					// is read again by the next full download.
					break
				}
				addRef(sh, l.K, l.I, l.M, l.C)
			}
			fh.Close()
		} else if !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		for id := range sh.CVEs {
			ids[id] = struct{}{}
		}
		if err := writeGzJSON(d.shardPath(next, n), sh); err != nil {
			return 0, err
		}
	}
	cur, old := d.shardsDir(), d.path("nvd", "shards.old")
	os.RemoveAll(old)
	d.dropShards()
	d.nvd.mu.Lock()
	defer d.nvd.mu.Unlock()
	if _, err := os.Stat(cur); err == nil {
		if err := os.Rename(cur, old); err != nil {
			return 0, err
		}
	}
	if err := os.Rename(next, cur); err != nil {
		return 0, err
	}
	d.nvd.shards, d.nvd.order = nil, nil
	os.RemoveAll(old)
	return len(ids), nil
}

// addRef puts one product's CVE in a shard, replacing an older copy.
func addRef(sh *nvdShard, key, id string, m cveMeta, c []intel.Criterion) {
	sh.CVEs[id] = m
	refs := sh.Products[key]
	for i := range refs {
		if refs[i].ID == id {
			refs[i].C = c
			return
		}
	}
	sh.Products[key] = append(refs, shardRef{ID: id, C: c})
}

// nvdIncremental applies the CVEs changed in [since, until), in windows
// of at most 120 days, to every shard. It returns how many CVEs the
// shards hold.
func (d *DB) nvdIncremental(ctx context.Context, base string, since, until time.Time) (int, error) {
	changed := map[string]nvdItem{}
	for from := since; from.Before(until); from = from.Add(nvdWindow) {
		to := from.Add(nvdWindow)
		if to.After(until) {
			to = until
		}
		for start := 0; ; {
			q := url.Values{}
			q.Set("lastModStartDate", nvdTime(from))
			q.Set("lastModEndDate", nvdTime(to))
			q.Set("resultsPerPage", strconv.Itoa(nvdPage))
			q.Set("startIndex", strconv.Itoa(start))
			total, seen, err := d.nvdPage(ctx, base, q, func(it nvdItem) error {
				changed[it.ID] = it
				if len(changed) > maxNVDChanges {
					return fmt.Errorf("more than %d CVEs changed", maxNVDChanges)
				}
				return nil
			})
			if err != nil {
				return 0, err
			}
			start += seen
			if seen == 0 || start >= total {
				break
			}
		}
	}
	return d.applyChanges(changed)
}

// applyChanges rewrites each shard with the changed CVEs: every old copy
// of them goes (they may name other products now), the new ones come in,
// and a rejected CVE simply goes.
func (d *DB) applyChanges(changed map[string]nvdItem) (int, error) {
	byShard := map[int][]stagedLine{}
	for _, it := range changed {
		if it.Rejected {
			continue
		}
		for _, k := range it.Keys {
			n := shardOf(k)
			byShard[n] = append(byShard[n], stagedLine{K: k, I: it.ID, M: it.Meta, C: it.Products[k]})
		}
	}
	ids := map[string]struct{}{}
	dir := d.shardsDir()
	defer d.dropShards()
	for n := range nvdShards {
		sh := newShard()
		p := d.shardPath(dir, n)
		if err := readGzJSON(p, sh, maxShard); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		dirty := len(byShard[n]) > 0
		if len(changed) > 0 {
			for id := range sh.CVEs {
				if _, ok := changed[id]; ok {
					delete(sh.CVEs, id)
					dirty = true
				}
			}
			if dirty {
				for k, refs := range sh.Products {
					kept := refs[:0]
					for _, r := range refs {
						if _, ok := changed[r.ID]; !ok {
							kept = append(kept, r)
						}
					}
					if len(kept) == 0 {
						delete(sh.Products, k)
					} else {
						sh.Products[k] = kept
					}
				}
			}
		}
		for _, l := range byShard[n] {
			addRef(sh, l.K, l.I, l.M, l.C)
		}
		for id := range sh.CVEs {
			ids[id] = struct{}{}
		}
		if dirty {
			if err := writeGzJSON(p, sh); err != nil {
				return 0, err
			}
		}
	}
	return len(ids), nil
}

// nvdTime writes a time as the NVD API takes it.
func nvdTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000") + "+00:00"
}

// nvdPage asks the API for one page, waiting between requests to stay
// under the rate limit and trying again when told to slow down. It returns
// the total the API reports and how many records the page held.
func (d *DB) nvdPage(ctx context.Context, base string, q url.Values, fn func(nvdItem) error) (int, int, error) {
	if err := checkURL(base); err != nil {
		return 0, 0, err
	}
	key := d.cfg.NVDAPIKey
	var lastErr error
	for attempt := range 4 {
		if attempt > 0 {
			// Slowed down or a server error: wait longer each time.
			if err := sleep(ctx, time.Duration(attempt)*10*d.nvdGap()); err != nil {
				return 0, 0, err
			}
		}
		if err := d.nvdWait(ctx); err != nil {
			return 0, 0, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+q.Encode(), nil)
		if err != nil {
			return 0, 0, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "Vigil vulnerability scanner")
		if key != "" {
			req.Header.Set(nvdKeyHeader, key)
		}
		resp, err := d.hc.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return 0, 0, ctx.Err()
			}
			lastErr = err
			continue
		}
		switch {
		case resp.StatusCode == http.StatusForbidden && key != "":
			resp.Body.Close()
			return 0, 0, errors.New("the NVD refused the API key; check it, or remove it to sync more slowly without one")
		case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			resp.Body.Close()
			lastErr = fmt.Errorf("%s answered %s", hostOf(base), resp.Status)
			continue
		case resp.StatusCode != http.StatusOK:
			resp.Body.Close()
			return 0, 0, fmt.Errorf("%s answered %s", hostOf(base), resp.Status)
		}
		total, seen, err := parseNVD(io.LimitReader(resp.Body, maxNVDBody), fn)
		resp.Body.Close()
		if err != nil {
			return 0, 0, fmt.Errorf("could not read the NVD's answer: %w", err)
		}
		return total, seen, nil
	}
	return 0, 0, lastErr
}

func (d *DB) nvdGap() time.Duration {
	switch {
	case d.cfg.NVDGap > 0:
		return d.cfg.NVDGap
	case d.cfg.NVDAPIKey != "":
		return 700 * time.Millisecond
	}
	return 6500 * time.Millisecond
}

// nvdWait holds a request until it may go.
func (d *DB) nvdWait(ctx context.Context) error {
	c := &d.nvd
	c.mu.Lock()
	next := c.last.Add(d.nvdGap())
	if now := time.Now(); next.Before(now) {
		next = now
	}
	c.last = next
	c.mu.Unlock()
	return sleep(ctx, time.Until(next))
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// nvdLocal builds the shards from NVD JSON 2.0 files in a folder (API
// pages or the yearly data feeds, gzipped or not), when they changed.
func (d *DB) nvdLocal(ctx context.Context, p string) (int, func(*sourceState), error) {
	var files []string
	fi, err := os.Stat(p)
	if err != nil {
		return 0, nil, err
	}
	if fi.IsDir() {
		ents, err := os.ReadDir(p)
		if err != nil {
			return 0, nil, err
		}
		for _, e := range ents {
			n := strings.ToLower(e.Name())
			if !e.IsDir() && (strings.HasSuffix(n, ".json") || strings.HasSuffix(n, ".json.gz")) {
				files = append(files, filepath.Join(p, e.Name()))
			}
		}
	} else {
		files = []string{p}
	}
	if len(files) == 0 {
		return 0, nil, errors.New("the folder holds no NVD .json or .json.gz files")
	}
	sig := fileSig(files...)
	st := d.stateOf(srcNVD)
	if _, err := os.Stat(d.shardsDir()); err == nil && st.Sig == sig && st.Location == d.cfg.NVD && st.Error == "" {
		return st.Records, nil, nil
	}
	staging := d.path("nvd", "staging-local")
	os.RemoveAll(staging)
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return 0, nil, err
	}
	defer os.RemoveAll(staging)
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		var items []nvdItem
		flush := func() error {
			err := stage(staging, items)
			items = items[:0]
			return err
		}
		err := readMaybeGz(f, maxNVDFile, func(r io.Reader) error {
			_, _, err := parseNVD(r, func(it nvdItem) error {
				items = append(items, it)
				if len(items) >= 5000 {
					return flush()
				}
				return nil
			})
			return err
		})
		if err == nil {
			err = flush()
		}
		if err != nil {
			return 0, nil, fmt.Errorf("could not read %s: %w", f, err)
		}
	}
	n, err := d.buildShards(staging)
	if err != nil {
		return 0, nil, err
	}
	return n, func(s *sourceState) { s.Sig = sig; s.Since = time.Time{} }, nil
}

// readMaybeGz opens a file, inflating it when gzipped, and reads at most
// limit bytes of it.
func readMaybeGz(path string, limit int64, fn func(io.Reader) error) error {
	fh, err := os.Open(path)
	if err != nil {
		return err
	}
	defer fh.Close()
	br := bufio.NewReader(fh)
	var r io.Reader = br
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer zr.Close()
		r = zr
	}
	return fn(io.LimitReader(r, limit))
}

// nvdVuln is one CVE of the API's answer, the parts read here; the same
// as intel's nvdResponse.
type nvdVuln struct {
	CVE struct {
		ID           string `json:"id"`
		Published    string `json:"published"`
		VulnStatus   string `json:"vulnStatus"`
		CISAAdded    string `json:"cisaExploitAdd"`
		Descriptions []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"descriptions"`
		Metrics        map[string][]nvdMetric `json:"metrics"`
		Configurations []struct {
			Nodes []struct {
				Negate   bool `json:"negate"`
				CPEMatch []struct {
					Vulnerable bool   `json:"vulnerable"`
					Criteria   string `json:"criteria"`
					StartIncl  string `json:"versionStartIncluding"`
					StartExcl  string `json:"versionStartExcluding"`
					EndIncl    string `json:"versionEndIncluding"`
					EndExcl    string `json:"versionEndExcluding"`
				} `json:"cpeMatch"`
			} `json:"nodes"`
		} `json:"configurations"`
	} `json:"cve"`
}

// nvdMetric is one CVSS score of a CVE.
type nvdMetric struct {
	Type     string `json:"type"`
	CVSSData struct {
		Version      string  `json:"version"`
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"`
}

// parseNVD reads an API page or a data feed (the same JSON 2.0 format)
// one CVE at a time, so a yearly feed never sits in memory whole. It calls
// fn for each CVE with an ID, rejected ones included (marked), and returns
// totalResults and how many CVE records it read.
func parseNVD(r io.Reader, fn func(nvdItem) error) (total, seen int, err error) {
	dec := json.NewDecoder(r)
	if err := expectDelim(dec, '{'); err != nil {
		return 0, 0, err
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return 0, 0, err
		}
		k, _ := t.(string)
		switch k {
		case "totalResults":
			if err := dec.Decode(&total); err != nil {
				return 0, 0, err
			}
		case "vulnerabilities":
			if err := expectDelim(dec, '['); err != nil {
				return 0, 0, err
			}
			for dec.More() {
				var v nvdVuln
				if err := dec.Decode(&v); err != nil {
					return 0, 0, err
				}
				seen++
				it, ok := nvdItemOf(&v)
				if !ok {
					continue
				}
				if err := fn(it); err != nil {
					return 0, 0, err
				}
			}
			if err := expectDelim(dec, ']'); err != nil {
				return 0, 0, err
			}
		default:
			if err := skipValue(dec); err != nil {
				return 0, 0, err
			}
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return 0, 0, err
	}
	if total < seen {
		total = seen
	}
	return total, seen, nil
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); !ok || d != want {
		return fmt.Errorf("expected %q in the JSON, found %v", want, t)
	}
	return nil
}

// skipValue skips one JSON value without keeping it.
func skipValue(dec *json.Decoder) error {
	depth := 0
	for {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := t.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			default:
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
	}
}

// nvdItemOf keeps what intel.NVD.Product would keep of a CVE, for every
// product it names: vulnerable cpeMatch entries of nodes that are not
// negated, the score intel's score picks, and cisaExploitAdd.
func nvdItemOf(v *nvdVuln) (nvdItem, bool) {
	c := &v.CVE
	if c.ID == "" || len(c.ID) > 40 {
		return nvdItem{}, false
	}
	it := nvdItem{ID: c.ID, Products: map[string][]intel.Criterion{}}
	if strings.EqualFold(c.VulnStatus, "Rejected") {
		it.Rejected = true
		return it, true
	}
	it.Meta.KEV = short(c.CISAAdded, 10)
	if len(c.Published) >= 10 {
		it.Meta.Pub = c.Published[:10]
	}
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			it.Meta.Desc = truncate(d.Value, maxDescLen)
			break
		}
	}
	it.Meta.CVSS, it.Meta.Ver, it.Meta.Sev = score(c.Metrics)
	for _, cfg := range c.Configurations {
		for _, node := range cfg.Nodes {
			if node.Negate {
				continue
			}
			for _, m := range node.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				p, ok := intel.ParseCPE(m.Criteria)
				if !ok {
					continue
				}
				k := p.Key()
				if _, seen := it.Products[k]; !seen {
					it.Keys = append(it.Keys, k)
				}
				it.Products[k] = append(it.Products[k], intel.Criterion{Version: p.Version, Update: p.Update,
					StartIncl: m.StartIncl, StartExcl: m.StartExcl, EndIncl: m.EndIncl, EndExcl: m.EndExcl})
			}
		}
	}
	return it, true
}

// score picks a CVE's base score as intel does: CVSS 3.1, then 3.0, 4.0
// and 2.0, from the NVD's own (Primary) analysis when it has one.
func score(metrics map[string][]nvdMetric) (float64, string, string) {
	for _, key := range []string{"cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"} {
		ms := metrics[key]
		if len(ms) == 0 {
			continue
		}
		m := ms[0]
		for _, x := range ms {
			if x.Type == "Primary" {
				m = x
				break
			}
		}
		sev := m.CVSSData.BaseSeverity
		if sev == "" {
			sev = m.BaseSeverity
		}
		if sev == "" {
			sev = intel.SeverityFor(m.CVSSData.BaseScore)
		}
		return m.CVSSData.BaseScore, m.CVSSData.Version, strings.ToLower(sev)
	}
	return 0, "", "unknown"
}
