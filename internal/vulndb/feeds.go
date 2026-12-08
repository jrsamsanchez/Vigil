// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package vulndb

// The KEV and EPSS parsers are adapted from Signalith's
// internal/vulnscan/exploits.go (https://github.com/jrsamsanchez/Signalith,
// Apache-2.0), so both tools read the feeds the same way.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/jrsamsanchez/vigil/internal/intel"
)

const (
	maxKEVBytes      = 32 << 20
	maxEPSSGz        = 64 << 20
	maxEPSSBytes     = 128 << 20
	epssLocalName    = "epss_scores-current.csv.gz"
	kevLocalName     = "known_exploited_vulnerabilities.json"
	kevFile          = "kev.json.gz"
	epssFile         = "epss.bin.gz"
	maxEPSSStoreSize = 64 << 20
)

type kevData struct {
	mu     sync.Mutex
	loaded bool
	m      map[string]intel.KEVEntry
}

type epssData struct {
	mu     sync.Mutex
	loaded bool
	rows   []epssRow
}

// epssRow is one CVE's score, 16 bytes.
type epssRow struct {
	key        uint64
	score, pct float32
}

// cveKey turns CVE-2024-6387 into a sortable number.
func cveKey(id string) (uint64, bool) {
	rest, ok := strings.CutPrefix(strings.ToUpper(strings.TrimSpace(id)), "CVE-")
	if !ok {
		return 0, false
	}
	ys, ns, ok := strings.Cut(rest, "-")
	if !ok || len(ys) != 4 || len(ns) < 4 || len(ns) > 9 {
		return 0, false
	}
	y, err1 := strconv.ParseUint(ys, 10, 16)
	n, err2 := strconv.ParseUint(ns, 10, 32)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return y*1_000_000_000 + n, true
}

// KEV looks a CVE up in CISA's Known Exploited Vulnerabilities catalog.
func (d *DB) KEV(cve string) (intel.KEVEntry, bool) {
	k := &d.kev
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.loaded {
		k.loaded = true
		if err := readGzJSON(d.path(kevFile), &k.m, maxKEVBytes*2); err != nil && !errors.Is(err, os.ErrNotExist) {
			d.log.Warn("could not load the KEV catalog", "err", err)
		}
	}
	e, ok := k.m[strings.ToUpper(strings.TrimSpace(cve))]
	return e, ok
}

// EPSS looks a CVE's exploit prediction score up.
func (d *DB) EPSS(cve string) (intel.EPSSScore, bool) {
	e := &d.epss
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.loaded {
		e.loaded = true
		rows, err := loadEPSS(d.path(epssFile))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			d.log.Warn("could not load the EPSS scores", "err", err)
		}
		e.rows = rows
	}
	k, ok := cveKey(cve)
	if !ok {
		return intel.EPSSScore{}, false
	}
	i := sort.Search(len(e.rows), func(i int) bool { return e.rows[i].key >= k })
	if i < len(e.rows) && e.rows[i].key == k {
		r := e.rows[i]
		return intel.EPSSScore{EPSS: float64(r.score), Percentile: float64(r.pct)}, true
	}
	return intel.EPSSScore{}, false
}

func (d *DB) syncKEV(ctx context.Context) error {
	loc := d.cfg.KEV
	if strings.EqualFold(loc, Off) {
		return nil
	}
	src := loc
	if p, ok := isLocal(loc); ok {
		src = localFile(p, kevLocalName)
	}
	m, err := func() (map[string]intel.KEVEntry, error) {
		b, err := d.fetchBytes(ctx, src, maxKEVBytes, map[string]string{"Accept": "application/json"})
		if err != nil {
			return nil, err
		}
		m, err := ParseKEV(b)
		if err != nil {
			return nil, err
		}
		return m, writeGzJSON(d.path(kevFile), m)
	}()
	if err != nil {
		err = fmt.Errorf("could not sync CISA's Known Exploited Vulnerabilities catalog from %s: %w", redact(src), err)
	} else {
		d.kev.mu.Lock()
		d.kev.m, d.kev.loaded = m, true
		d.kev.mu.Unlock()
	}
	d.record(srcKEV, loc, len(m), err, nil)
	return err
}

// ParseKEV reads CISA's catalog, as JSON.
func ParseKEV(b []byte) (map[string]intel.KEVEntry, error) {
	var doc struct {
		Vulnerabilities []intel.KEVEntry `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("it is not the JSON CISA publishes: %w", err)
	}
	out := make(map[string]intel.KEVEntry, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if _, ok := cveKey(id); !ok {
			continue
		}
		out[id] = intel.KEVEntry{CVEID: id, VendorProject: short(v.VendorProject, 100), Product: short(v.Product, 100),
			DateAdded: short(v.DateAdded, 10), RequiredAction: short(v.RequiredAction, 400), DueDate: short(v.DueDate, 10),
			KnownRansomware: short(v.KnownRansomware, 20)}
	}
	if len(out) == 0 {
		return nil, errors.New("the catalog lists no CVEs")
	}
	return out, nil
}

func (d *DB) syncEPSS(ctx context.Context) error {
	loc := d.cfg.EPSS
	if strings.EqualFold(loc, Off) {
		return nil
	}
	src := loc
	if p, ok := isLocal(loc); ok {
		src = localFile(p, epssLocalName)
	}
	rows, err := func() ([]epssRow, error) {
		b, err := d.fetchBytes(ctx, src, maxEPSSGz, nil)
		if err != nil {
			return nil, err
		}
		rows, _, err := parseEPSS(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		enc, err := encodeEPSS(rows)
		if err != nil {
			return nil, err
		}
		return rows, writeFileAtomic(d.path(epssFile), enc)
	}()
	if err != nil {
		err = fmt.Errorf("could not sync FIRST's EPSS scores from %s: %w", redact(src), err)
	} else {
		d.epss.mu.Lock()
		d.epss.rows, d.epss.loaded = rows, true
		d.epss.mu.Unlock()
	}
	d.record(srcEPSS, loc, len(rows), err, nil)
	return err
}

// parseEPSS reads FIRST's daily scores: CSV, gzipped or not, with a first
// line such as #model_version:v2025.03.14,score_date:2026-10-15T00:00:00Z
// and a header cve,epss,percentile. It returns the scores sorted by CVE
// and the score date.
func parseEPSS(r io.Reader) ([]epssRow, string, error) {
	br := bufio.NewReader(r)
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, "", fmt.Errorf("the EPSS file is not valid gzip: %w", err)
		}
		defer zr.Close()
		br = bufio.NewReader(io.LimitReader(zr, maxEPSSBytes))
	}
	var rows []epssRow
	date := ""
	sc := bufio.NewScanner(br)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	header := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "#"):
			for _, kv := range strings.Split(strings.TrimPrefix(line, "#"), ",") {
				if k, v, ok := strings.Cut(kv, ":"); ok && strings.TrimSpace(k) == "score_date" {
					date = short(strings.TrimSpace(v), 10)
				}
			}
			continue
		case !header && strings.HasPrefix(strings.ToLower(line), "cve,"):
			header = true
			continue
		}
		f := strings.Split(line, ",")
		if len(f) < 3 {
			continue
		}
		k, ok := cveKey(f[0])
		s, err1 := strconv.ParseFloat(strings.TrimSpace(f[1]), 64)
		p, err2 := strconv.ParseFloat(strings.TrimSpace(f[2]), 64)
		if !ok || err1 != nil || err2 != nil || !(s >= 0 && s <= 1) || !(p >= 0 && p <= 1) {
			continue
		}
		rows = append(rows, epssRow{key: k, score: float32(s), pct: float32(p)})
	}
	if err := sc.Err(); err != nil {
		return nil, "", fmt.Errorf("the EPSS file could not be read: %w", err)
	}
	if len(rows) == 0 {
		return nil, "", errors.New("the EPSS file has no scores")
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].key < rows[j].key })
	// One score per CVE: keep the last of any repeats.
	out := rows[:0]
	for i, r := range rows {
		if i+1 < len(rows) && rows[i+1].key == r.key {
			continue
		}
		out = append(out, r)
	}
	return out, date, nil
}

// encodeEPSS packs the scores: 16 bytes a CVE, gzipped.
func encodeEPSS(rows []epssRow) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	b := make([]byte, 16)
	for _, r := range rows {
		binary.LittleEndian.PutUint64(b, r.key)
		binary.LittleEndian.PutUint32(b[8:], math.Float32bits(r.score))
		binary.LittleEndian.PutUint32(b[12:], math.Float32bits(r.pct))
		if _, err := zw.Write(b); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func loadEPSS(path string) ([]epssRow, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	zr, err := gzip.NewReader(fh)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, maxEPSSStoreSize))
	if err != nil {
		return nil, err
	}
	rows := make([]epssRow, 0, len(raw)/16)
	for i := 0; i+16 <= len(raw); i += 16 {
		rows = append(rows, epssRow{key: binary.LittleEndian.Uint64(raw[i:]),
			score: math.Float32frombits(binary.LittleEndian.Uint32(raw[i+8:])),
			pct:   math.Float32frombits(binary.LittleEndian.Uint32(raw[i+12:]))})
	}
	return rows, nil
}
