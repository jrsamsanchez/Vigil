// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Adapted from Signalith's internal/vulnscan/osv.go and packages.go
// (https://github.com/jrsamsanchez/Signalith, Apache-2.0), so that Vigil
// and Signalith match installed packages to distribution advisories in
// exactly the same way. Vigil adds Alpine, and keeps each release's index
// on disk instead of in Signalith's store.

package vulndb

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/jrsamsanchez/vigil/internal/intel"
	"github.com/jrsamsanchez/vigil/internal/model"
)

// Distributions fix CVEs in their own builds without changing the upstream
// version, so the version a banner shows cannot say whether a package is
// fixed. The packages a credentialed scan lists can: each has the exact
// distribution version, which is matched here to the distribution's own
// advisories, as OSV.dev publishes them in one format for Debian, Ubuntu,
// Red Hat, AlmaLinux, Rocky Linux and Alpine. A package is vulnerable only
// when its installed version sorts before the version the distribution
// fixed.

// Ecosystem is a distribution release as OSV.dev names it.
type Ecosystem struct {
	// Name is how advisories name it: Debian:12, Ubuntu:22.04:LTS,
	// AlmaLinux:9, Rocky Linux:9, Alpine:v3.19, or for Red Hat the start
	// of names such as Red Hat:enterprise_linux:9::appstream.
	Name string `json:"name"`
	// Feed is the folder of its bulk download, <base>/<Feed>/all.zip.
	Feed string `json:"feed"`
	// Kind is the package format: deb, rpm or apk.
	Kind string `json:"kind"`
	// Distro names it for people: Ubuntu 22.04.
	Distro string `json:"distro"`
	// Source is PackageVuln.Source: debian, ubuntu, redhat, alma, rocky
	// or alpine.
	Source string `json:"source"`
}

// EcosystemFor is the ecosystem of a system from its os-release ID and
// VERSION_ID. ok is false for a system OSV.dev has no advisories for here.
func EcosystemFor(id, version string) (Ecosystem, bool) {
	majorS, rest, _ := strings.Cut(strings.TrimSpace(version), ".")
	minorS, _, _ := strings.Cut(rest, ".")
	major, err := strconv.Atoi(majorS)
	if err != nil || major <= 0 || major > 999 {
		return Ecosystem{}, false
	}
	minor, err := strconv.Atoi(minorS)
	if err != nil || minor < 0 || minor > 99 {
		minor = 0
	}
	m := strconv.Itoa(major)
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "debian":
		return Ecosystem{Name: "Debian:" + m, Feed: "Debian:" + m, Kind: "deb", Distro: "Debian " + m, Source: "debian"}, true
	case "ubuntu":
		v := fmt.Sprintf("%d.%02d", major, minor)
		name := "Ubuntu:" + v
		// Long-term support releases are the April ones of even years.
		if major%2 == 0 && minor == 4 {
			name += ":LTS"
		}
		return Ecosystem{Name: name, Feed: name, Kind: "deb", Distro: "Ubuntu " + v, Source: "ubuntu"}, true
	case "almalinux":
		return Ecosystem{Name: "AlmaLinux:" + m, Feed: "AlmaLinux", Kind: "rpm", Distro: "AlmaLinux " + m, Source: "alma"}, true
	case "rocky":
		return Ecosystem{Name: "Rocky Linux:" + m, Feed: "Rocky Linux", Kind: "rpm", Distro: "Rocky Linux " + m, Source: "rocky"}, true
	case "rhel":
		return Ecosystem{Name: "Red Hat:enterprise_linux:" + m, Feed: "Red Hat", Kind: "rpm", Distro: "Red Hat Enterprise Linux " + m, Source: "redhat"}, true
	case "alpine":
		v := fmt.Sprintf("v%d.%d", major, minor)
		return Ecosystem{Name: "Alpine:" + v, Feed: "Alpine:" + v, Kind: "apk", Distro: "Alpine " + v[1:], Source: "alpine"}, true
	}
	return Ecosystem{}, false
}

// Has reports whether an advisory's ecosystem name is this release. Red
// Hat names each repository of a release (::baseos, ::appstream) and
// newer releases with their minor version (:10.2).
func (e Ecosystem) Has(name string) bool {
	if name == e.Name {
		return true
	}
	if strings.HasPrefix(e.Name, "Red Hat:") {
		return strings.HasPrefix(name, e.Name+":") || strings.HasPrefix(name, e.Name+".")
	}
	return false
}

// Compare compares two package versions as the release's package manager
// does.
func (e Ecosystem) Compare(a, b string) int {
	switch e.Kind {
	case "rpm":
		return CompareRPM(a, b)
	case "apk":
		return CompareAPK(a, b)
	}
	return CompareDebian(a, b)
}

// osvSource is a release's name in Status.
func osvSource(e Ecosystem) string { return "osv:" + e.Name }

// osvRecord is one OSV advisory, the parts read here.
type osvRecord struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream"`
	Related   []string `json:"related"`
	Published string   `json:"published"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Severity []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
		Ranges []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		Specific struct {
			UbuntuPriority string `json:"ubuntu_priority"`
			Urgency        string `json:"urgency"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

// osvAdvisory is what is kept of an advisory.
type osvAdvisory struct {
	ID          string   `json:"id"`
	CVEs        []string `json:"cves"`
	Description string   `json:"d,omitempty"`
	CVSS        float64  `json:"s,omitempty"`
	CVSSVersion string   `json:"v,omitempty"`
	Published   string   `json:"p,omitempty"`
}

// osvEvent is one event of a range: introduced, fixed or last_affected.
type osvEvent struct {
	Kind    string `json:"k"` // i, f or l
	Version string `json:"v"`
}

// osvAffected is one package's ranges in one advisory.
type osvAffected struct {
	Adv int `json:"a"` // index in OSVIndex.Advs
	// Severity is the distribution's own rating, for an advisory with no
	// CVSS 3 vector.
	Severity string       `json:"s"`
	Ranges   [][]osvEvent `json:"r"`
}

// OSVIndex is one release's advisories, by package name.
type OSVIndex struct {
	Ecosystem Ecosystem                `json:"ecosystem"`
	Advs      []*osvAdvisory           `json:"advisories"`
	Pkgs      map[string][]osvAffected `json:"packages"`
	// CVEs are the advisories about one CVE each, by CVE.
	CVEs map[string]int `json:"cves"`
}

// NewOSVIndex returns an empty index for a release.
func NewOSVIndex(e Ecosystem) *OSVIndex {
	return &OSVIndex{Ecosystem: e, Pkgs: map[string][]osvAffected{}, CVEs: map[string]int{}}
}

// Add reads one advisory and keeps the ranges it gives packages of the
// release. Withdrawn advisories, and advisories that name no CVE (bug
// fixes and enhancements), are left out.
func (x *OSVIndex) Add(raw []byte) error {
	var r osvRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	x.add(&r)
	return nil
}

// add keeps what one parsed advisory gives the release. It does not
// change r, so one record can be added to the index of each release.
func (x *OSVIndex) add(r *osvRecord) {
	if r.ID == "" || r.Withdrawn != "" {
		return
	}
	adv := &osvAdvisory{ID: short(r.ID, 80), CVEs: recordCVEs(*r)}
	if len(adv.CVEs) == 0 {
		return
	}
	kept := false
	idx := len(x.Advs)
	for _, a := range r.Affected {
		if !x.Ecosystem.Has(a.Package.Ecosystem) || a.Package.Name == "" || len(a.Package.Name) > 200 {
			continue
		}
		var ranges [][]osvEvent
		for _, rg := range a.Ranges {
			if rg.Type != "ECOSYSTEM" {
				continue
			}
			var evs []osvEvent
			fix := false
			for _, e := range rg.Events {
				switch {
				case e["introduced"] != "":
					evs = append(evs, osvEvent{"i", short(e["introduced"], 200)})
				case e["fixed"] != "":
					evs = append(evs, osvEvent{"f", short(e["fixed"], 200)})
					fix = true
				case e["last_affected"] != "":
					evs = append(evs, osvEvent{"l", short(e["last_affected"], 200)})
				}
			}
			// A range with no fix can never be reported (fixedAfter).
			if fix {
				ranges = append(ranges, sortEvents(evs, x.Ecosystem.Compare))
			}
		}
		if len(ranges) == 0 {
			continue
		}
		if !kept {
			kept = true
			fillAdvisory(adv, *r)
			x.Advs = append(x.Advs, adv)
		}
		sev := distroSeverity(a.Specific.UbuntuPriority, a.Specific.Urgency, r.Summary)
		if adv.CVSS == 0 {
			for _, s := range a.Severity {
				if score, v, ok := CVSS3Score(s.Score); ok && s.Type == "CVSS_V3" {
					adv.CVSS, adv.CVSSVersion = score, v
					break
				}
			}
		}
		x.Pkgs[a.Package.Name] = append(x.Pkgs[a.Package.Name], osvAffected{Adv: idx, Severity: sev, Ranges: ranges})
	}
	if !kept {
		return
	}
	// An advisory about one CVE describes and scores it best, also for
	// the notices that name it with others.
	if len(adv.CVEs) == 1 {
		if old, ok := x.CVEs[adv.CVEs[0]]; !ok || (x.Advs[old].CVSS == 0 && adv.CVSS > 0) {
			x.CVEs[adv.CVEs[0]] = idx
		}
	}
}

// recordCVEs are the CVEs an advisory is about: its own ID, or the ones
// it names as aliases, upstream or related.
func recordCVEs(r osvRecord) []string {
	var out []string
	seen := map[string]bool{}
	add := func(id string) {
		id = strings.ToUpper(strings.TrimSpace(id))
		if _, ok := cveKey(id); ok && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	add(r.ID)
	// UBUNTU-CVE-2023-38408 and DEBIAN-CVE-... are about one CVE.
	if i := strings.Index(strings.ToUpper(r.ID), "CVE-"); i > 0 {
		add(r.ID[i:])
	}
	for _, list := range [][]string{r.Aliases, r.Upstream, r.Related} {
		for _, id := range list {
			add(id)
		}
	}
	if len(out) > 50 {
		out = out[:50]
	}
	return out
}

func fillAdvisory(adv *osvAdvisory, r osvRecord) {
	d := strings.TrimSpace(r.Details)
	if s := strings.TrimSpace(r.Summary); s != "" {
		d = strings.TrimSpace(strings.TrimSuffix(s, ".") + ". " + d)
	}
	adv.Description = truncate(d, maxDescLen)
	if len(r.Published) >= 10 {
		adv.Published = r.Published[:10]
	}
	for _, s := range r.Severity {
		if score, v, ok := CVSS3Score(s.Score); ok && s.Type == "CVSS_V3" {
			adv.CVSS, adv.CVSSVersion = score, v
			return
		}
	}
}

// distroSeverity is the distribution's own rating of an advisory: Ubuntu's
// priority, Debian's urgency, or the Critical, Important, Moderate or Low
// that starts a Red Hat, AlmaLinux or Rocky Linux advisory's summary.
func distroSeverity(ubuntu, urgency, summary string) string {
	for _, v := range []string{ubuntu, strings.TrimRight(urgency, "*")} {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "critical":
			return "critical"
		case "high":
			return "high"
		case "medium":
			return "medium"
		case "low", "negligible", "unimportant":
			return "low"
		}
	}
	word, _, _ := strings.Cut(summary, ":")
	switch strings.ToLower(strings.TrimSpace(word)) {
	case "critical":
		return "critical"
	case "important":
		return "high"
	case "moderate":
		return "medium"
	case "low":
		return "low"
	}
	return "unknown"
}

// sortEvents puts a range's events in version order, an introduced 0
// first. It is done once, as an advisory is read.
func sortEvents(evs []osvEvent, cmp func(a, b string) int) []osvEvent {
	sort.SliceStable(evs, func(i, j int) bool {
		x, y := evs[i], evs[j]
		if x.Kind == "i" && x.Version == "0" {
			return !(y.Kind == "i" && y.Version == "0")
		}
		if y.Kind == "i" && y.Version == "0" {
			return false
		}
		return cmp(x.Version, y.Version) < 0
	})
	return evs
}

// fixedAfter returns the version the distribution fixed a package in,
// when version is in one of its affected ranges and a fix exists. A range
// with no fix yet (only introduced, or last_affected) is not reported: the
// point is a package that an update would fix.
func (a osvAffected) fixedAfter(version string, cmp func(a, b string) int) (string, bool) {
	best := ""
	for _, sorted := range a.Ranges {
		affected, fix := false, ""
	events:
		for _, e := range sorted {
			switch e.Kind {
			case "i":
				if e.Version != "0" && cmp(version, e.Version) < 0 {
					break events
				}
				affected = true
			case "f":
				if cmp(version, e.Version) < 0 {
					if affected {
						fix = e.Version
					}
					break events
				}
				affected = false
			case "l":
				if cmp(version, e.Version) <= 0 {
					// Affected, with no fix known in this range.
					break events
				}
				affected = false
			}
		}
		if affected && fix != "" && (best == "" || cmp(fix, best) > 0) {
			best = fix
		}
	}
	return best, best != ""
}

// Limits on one bulk download. maxOSVInflate caps what all its files
// inflate to together: a zip's entries can all point at the same data.
const (
	maxOSVFiles  = 500000
	maxOSVRecord = 4 << 20
	maxOSVIndex  = 2 << 30
)

var (
	maxOSVInflate int64 = 6 << 30
	// maxOSVZip caps one download: Ubuntu's, the largest, is about 160 MB.
	maxOSVZip int64 = 512 << 20
)

// ReadOSVZipAll reads one bulk download (all.zip, one JSON advisory a
// file) once for several releases that share it, such as Red Hat
// Enterprise Linux 8 and 9, and returns an index for each, in the order
// given. Entries are read into memory, never written to disk by name.
// Advisories larger than 4 MB, or that are not valid, are skipped.
func ReadOSVZipAll(ctx context.Context, r io.ReaderAt, size int64, ecos []Ecosystem) ([]*OSVIndex, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("the advisories are not a zip file: %w", err)
	}
	if len(zr.File) > maxOSVFiles {
		return nil, fmt.Errorf("the advisories hold more than %d files", maxOSVFiles)
	}
	xs := make([]*OSVIndex, len(ecos))
	for i, e := range ecos {
		xs[i] = NewOSVIndex(e)
	}
	read := 0
	var inflated int64
	for i, f := range zr.File {
		if i%1000 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !strings.HasSuffix(f.Name, ".json") || f.UncompressedSize64 > maxOSVRecord {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxOSVRecord+1))
		rc.Close()
		if inflated += int64(len(b)); inflated > maxOSVInflate {
			return nil, fmt.Errorf("the advisories inflate to more than %d GB", maxOSVInflate>>30)
		}
		if err != nil || len(b) > maxOSVRecord {
			continue
		}
		var rec osvRecord
		if json.Unmarshal(b, &rec) != nil {
			continue
		}
		read++
		for _, x := range xs {
			x.add(&rec)
		}
	}
	if read == 0 {
		return nil, errors.New("the advisories hold no OSV records")
	}
	return xs, nil
}

// osvCache holds the releases' indexes loaded so far.
type osvCache struct {
	mu sync.Mutex
	m  map[string]*OSVIndex
}

func (d *DB) osvPath(e Ecosystem) string {
	var b strings.Builder
	for _, r := range e.Name {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return d.path("osv", b.String()+".json.gz")
}

// osvIndex returns a release's index, from memory or the disk.
func (d *DB) osvIndex(e Ecosystem) (*OSVIndex, error) {
	c := &d.osv
	c.mu.Lock()
	defer c.mu.Unlock()
	if x := c.m[e.Name]; x != nil {
		return x, nil
	}
	x := &OSVIndex{}
	if err := readGzJSON(d.osvPath(e), x, maxOSVIndex); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w (%s advisories)", ErrNotSynced, e.Distro)
		}
		return nil, err
	}
	x.Ecosystem = e
	if x.Pkgs == nil {
		x.Pkgs = map[string][]osvAffected{}
	}
	if x.CVEs == nil {
		x.CVEs = map[string]int{}
	}
	if c.m == nil {
		c.m = map[string]*OSVIndex{}
	}
	c.m[e.Name] = x
	return x, nil
}

// wantedFeeds groups the wanted releases by the download they share.
func (d *DB) wantedFeeds() map[string][]Ecosystem {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := map[string][]Ecosystem{}
	for _, e := range d.state.Wanted {
		out[e.Feed] = append(out[e.Feed], e)
	}
	return out
}

// Want registers the distribution release of an inventory, so its
// advisories are synced (now, if Run is running and they are missing, and
// daily after). Windows, macOS and releases OSV.dev does not cover are
// ignored. It does not wait; use Ensure to wait for the download.
func (d *DB) Want(inv *model.Inventory) {
	e, ok := d.want(inv)
	if !ok {
		return
	}
	if d.stateOf(osvSource(e)).Synced.IsZero() {
		select {
		case d.wake <- struct{}{}:
		default:
		}
	}
}

func (d *DB) want(inv *model.Inventory) (Ecosystem, bool) {
	if inv == nil || inv.OS != "linux" {
		return Ecosystem{}, false
	}
	e, ok := EcosystemFor(inv.DistroID, inv.VersionID)
	if !ok {
		return e, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, w := range d.state.Wanted {
		if w.Name == e.Name {
			return e, true
		}
	}
	d.state.Wanted = append(d.state.Wanted, e)
	if err := d.saveState(); err != nil {
		d.log.Warn("could not save the vulnerability database state", "err", err)
	}
	return e, true
}

// Ensure is Want, waiting for the release's advisories when they have
// never synced. It returns the download's error, if any.
func (d *DB) Ensure(ctx context.Context, inv *model.Inventory) error {
	e, ok := d.want(inv)
	if !ok || !d.stateOf(osvSource(e)).Synced.IsZero() {
		return nil
	}
	ecos := d.wantedFeeds()[e.Feed]
	return d.runJobs(ctx, []job{{"osv-feed:" + e.Feed, func(ctx context.Context) error {
		if !d.stateOf(osvSource(e)).Synced.IsZero() {
			return nil // another caller just synced it
		}
		return d.syncOSV(ctx, e.Feed, ecos)
	}}}, true)
}

// syncOSV downloads one bulk download and rebuilds the index of each
// release that shares it.
func (d *DB) syncOSV(ctx context.Context, feed string, ecos []Ecosystem) error {
	base := d.cfg.OSV
	if strings.EqualFold(base, Off) {
		return nil
	}
	xs, src, err := d.fetchOSV(ctx, base, feed, ecos)
	if err == nil {
		for _, x := range xs {
			if err = writeGzJSON(d.osvPath(x.Ecosystem), x); err != nil {
				break
			}
		}
	}
	var errs []error
	for i, e := range ecos {
		var n int
		var eErr error
		if err != nil {
			eErr = fmt.Errorf("could not download %s advisories from %s: %w", e.Distro, redact(src), err)
			errs = append(errs, eErr)
		} else {
			n = len(xs[i].Advs)
			d.osv.mu.Lock()
			if d.osv.m == nil {
				d.osv.m = map[string]*OSVIndex{}
			}
			d.osv.m[e.Name] = xs[i]
			d.osv.mu.Unlock()
		}
		d.record(osvSource(e), base, n, eErr, nil)
	}
	return errors.Join(errs...)
}

// fetchOSV reads a bulk download: downloaded to a temporary file, as a
// zip is read from its end, or from a folder on this machine.
func (d *DB) fetchOSV(ctx context.Context, base, feed string, ecos []Ecosystem) ([]*OSVIndex, string, error) {
	if dir, ok := isLocal(base); ok {
		// Windows allows no : in a folder name, so Debian_12 also works.
		src := filepath.Join(dir, feed, "all.zip")
		fh, err := os.Open(src)
		if err != nil {
			src = filepath.Join(dir, strings.ReplaceAll(feed, ":", "_"), "all.zip")
			fh, err = os.Open(src)
		}
		if err != nil {
			return nil, src, err
		}
		defer fh.Close()
		fi, err := fh.Stat()
		if err != nil {
			return nil, src, err
		}
		if fi.Size() > maxOSVZip {
			return nil, src, errTooLarge(maxOSVZip)
		}
		xs, err := ReadOSVZipAll(ctx, fh, fi.Size(), ecos)
		return xs, src, err
	}
	src := strings.TrimRight(base, "/") + "/" + url.PathEscape(feed) + "/all.zip"
	resp, err := d.get(ctx, src, nil)
	if err != nil {
		return nil, src, err
	}
	defer resp.Body.Close()
	if resp.ContentLength > maxOSVZip {
		return nil, src, errTooLarge(maxOSVZip)
	}
	if err := os.MkdirAll(d.path("tmp"), 0o700); err != nil {
		return nil, src, err
	}
	tmp, err := os.CreateTemp(d.path("tmp"), "osv-*.zip")
	if err != nil {
		return nil, src, err
	}
	defer func() {
		tmp.Close()
		os.Remove(tmp.Name())
	}()
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, maxOSVZip+1))
	if err != nil {
		return nil, src, err
	}
	if n > maxOSVZip {
		return nil, src, errTooLarge(maxOSVZip)
	}
	xs, err := ReadOSVZipAll(ctx, tmp, n, ecos)
	return xs, src, err
}

// maxPackageVersions is how many versions of one package are matched for
// a host. Several kernels can be installed at once, never hundreds.
const maxPackageVersions = 16

// PackageVulns matches a Linux inventory's packages to its release's
// advisories: deb versions compared as dpkg does, rpm as rpm does, apk as
// apk does. Only CVEs with a fixed version newer than the installed one
// are returned. macOS has no public package advisory feed: it returns
// nothing. A release no source covers returns ErrNotCovered; one not
// synced yet ErrNotSynced (call Want or Ensure first).
func (d *DB) PackageVulns(ctx context.Context, inv *model.Inventory) ([]model.PackageVuln, error) {
	if inv == nil || inv.OS == "darwin" || inv.OS == "windows" || strings.EqualFold(inv.DistroID, "macos") {
		return nil, nil
	}
	e, ok := EcosystemFor(inv.DistroID, inv.VersionID)
	if !ok {
		return nil, fmt.Errorf("%w: OSV.dev has no advisories for %q %q here (Debian, Ubuntu, Red Hat, AlmaLinux, Rocky Linux and Alpine are covered)",
			ErrNotCovered, short(inv.DistroID, 40), short(inv.VersionID, 20))
	}
	if strings.EqualFold(d.cfg.OSV, Off) {
		return nil, fmt.Errorf("%w: distribution advisories are turned off", ErrNotSynced)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	x, err := d.osvIndex(e)
	if err != nil {
		return nil, err
	}
	return x.Match(inv.Packages), nil
}

// Match returns the CVEs that apply to packages: one per source package
// and CVE, with the version that fixes it.
func (x *OSVIndex) Match(pkgs []model.Package) []model.PackageVuln {
	type key struct{ pkg, cve string }
	found := map[key]*model.PackageVuln{}
	var order []key
	// Each package and version is matched once, and at most
	// maxPackageVersions versions of one package: a forged list of
	// thousands of versions of one package cannot make a scan slow.
	seen := map[[2]string]bool{}
	versions := map[string]int{}
	cmp := x.Ecosystem.Compare
	for _, p := range pkgs {
		if p.Format != x.Ecosystem.Kind {
			continue
		}
		k, ver, name := x.packageKey(p)
		if k == "" || seen[[2]string{k, ver}] || versions[k] >= maxPackageVersions {
			continue
		}
		seen[[2]string{k, ver}] = true
		versions[k]++
		for _, a := range x.Pkgs[k] {
			fixed, ok := a.fixedAfter(ver, cmp)
			if !ok || a.Adv < 0 || a.Adv >= len(x.Advs) {
				continue
			}
			adv := x.Advs[a.Adv]
			for _, id := range adv.CVEs {
				// The advisory about this CVE alone, when there is one,
				// describes and scores it; else the one that matched.
				info := adv
				if i, ok := x.CVEs[id]; ok && i >= 0 && i < len(x.Advs) {
					if c := x.Advs[i]; c.CVSS > 0 || info.CVSS == 0 {
						info = c
					}
				}
				sev := a.Severity
				if info.CVSS > 0 {
					sev = intel.SeverityFor(info.CVSS)
				}
				notice := ""
				if !strings.Contains(strings.ToUpper(adv.ID), id) {
					notice = adv.ID
				}
				kk := key{name, id}
				v := found[kk]
				if v == nil {
					found[kk] = &model.PackageVuln{CVE: id, Package: name, Installed: ver, Fixed: fixed, Advisory: notice,
						Source: x.Ecosystem.Source, Severity: sev, CVSS: info.CVSS, Summary: info.Description}
					order = append(order, kk)
					continue
				}
				// Several advisories (a CVE record and the notice that
				// fixed it) name the same CVE: the newest fix fixes all.
				if cmp(fixed, v.Fixed) > 0 {
					v.Fixed = fixed
					if notice != "" {
						v.Advisory = notice
					}
				} else if v.Advisory == "" && notice != "" && cmp(fixed, v.Fixed) == 0 {
					v.Advisory = notice
				}
				if v.Severity == "unknown" && sev != "unknown" {
					v.Severity = sev
				}
			}
		}
	}
	out := make([]model.PackageVuln, 0, len(order))
	for _, k := range order {
		out = append(out, *found[k])
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		if a.CVSS != b.CVSS {
			return a.CVSS > b.CVSS
		}
		return a.CVE > b.CVE
	})
	return out
}

// packageKey is the name a package's advisories are written against, the
// version to compare and the name to report. Debian and Ubuntu advisories
// name source packages; Red Hat, AlmaLinux and Rocky Linux ones name
// binary packages (as Signalith matches them), falling back to the source
// package; Alpine's name the origin (source) package.
func (x *OSVIndex) packageKey(p model.Package) (key, version, name string) {
	switch p.Format {
	case "deb":
		name, version = debSource(p)
		return name, version, name
	case "rpm":
		name = rpmSourceName(p.Source)
		if name == "" {
			name = p.Name
		}
		if len(x.Pkgs[p.Name]) > 0 {
			return p.Name, p.Version, name
		}
		return name, p.Version, name
	}
	name = strings.TrimSpace(p.Source)
	if name == "" {
		name = p.Name
	}
	return name, p.Version, name
}

// debSource is the source package a deb was built from, and the source's
// version: dpkg names the source only when it differs from the package,
// and its version only when that differs too, as in "openssl (3.0.11-1)".
func debSource(p model.Package) (name, version string) {
	name, version = strings.TrimSpace(p.Source), p.Version
	if n, v, ok := strings.Cut(name, " ("); ok {
		name = strings.TrimSpace(n)
		if v = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), ")")); v != "" {
			version = v
		}
	}
	if name == "" {
		name = p.Name
	}
	return name, version
}

// rpmSourceName is the name of the source RPM a package was built from:
// openssh of openssh-8.0p1-19.el8_8.src.rpm. A bare name is kept.
func rpmSourceName(src string) string {
	src = strings.TrimSpace(src)
	if !strings.HasSuffix(src, ".rpm") {
		return src
	}
	s := strings.TrimSuffix(strings.TrimSuffix(src, ".rpm"), ".src")
	s = strings.TrimSuffix(s, ".nosrc")
	for range 2 {
		i := strings.LastIndexByte(s, '-')
		if i <= 0 {
			return ""
		}
		s = s[:i]
	}
	return s
}
