// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package vulndb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// Microsoft publishes its monthly security updates as CVRF documents: for
// each CVE, the products it affects and, for each product, the update (KB)
// that fixes it and the build that update brings Windows to. Vigil keeps
// the Windows rows of the last MSRCMonths months, one file per product, and
// matches a Windows host by its product and build: a CVE applies when none
// of its fixing updates is installed and the host's build (with its update
// build revision, which every cumulative update raises) is older than the
// fixed build. A row with no fixed build is never reported, since a later
// cumulative update may have replaced its KB.

const (
	maxMSRCList = 16 << 20
	maxCVRFDoc  = 128 << 20
	maxMSRCFile = 512 << 20
)

// msrcRow is one CVE's fix for one product.
type msrcRow struct {
	CVE   string  `json:"cve"`
	KB    string  `json:"kb"`
	Build string  `json:"build,omitempty"` // 10.0.22631.4460
	Sev   string  `json:"sev,omitempty"`
	CVSS  float64 `json:"cvss,omitempty"`
	Title string  `json:"title,omitempty"`
	Doc   string  `json:"doc,omitempty"` // 2024-Nov
}

// msrcDocFile is what is kept of one monthly document.
type msrcDocFile struct {
	ID       string               `json:"id"`
	Current  string               `json:"current"`
	Products map[string][]msrcRow `json:"products"`
}

// msrcIndex lists the products and the file of each.
type msrcIndex struct {
	Products map[string]string `json:"products"` // name -> file
}

type msrcCache struct {
	mu    sync.Mutex
	index *msrcIndex
	rows  map[string][]msrcRow
}

// cvrfUpdates is the list of documents, the parts read here.
type cvrfUpdates struct {
	Value []struct {
		ID                 string `json:"ID"`
		InitialReleaseDate string `json:"InitialReleaseDate"`
		CurrentReleaseDate string `json:"CurrentReleaseDate"`
	} `json:"value"`
}

type cvrfValue struct {
	Value string `json:"Value"`
}

// flexInt reads a number written as a number or a string.
type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*f = -1
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		*f = -1
		return nil
	}
	*f = flexInt(n)
	return nil
}

type cvrfBranch struct {
	Items     []cvrfBranch `json:"Items"`
	ProductID string       `json:"ProductID"`
	Value     string       `json:"Value"`
}

// cvrfDoc is one monthly CVRF document, the parts read here.
type cvrfDoc struct {
	DocumentTracking struct {
		CurrentReleaseDate string `json:"CurrentReleaseDate"`
	} `json:"DocumentTracking"`
	ProductTree struct {
		Branch          []cvrfBranch `json:"Branch"`
		FullProductName []struct {
			ProductID string `json:"ProductID"`
			Value     string `json:"Value"`
		} `json:"FullProductName"`
	} `json:"ProductTree"`
	Vulnerability []struct {
		Title   cvrfValue `json:"Title"`
		CVE     string    `json:"CVE"`
		Threats []struct {
			Type        flexInt   `json:"Type"`
			Description cvrfValue `json:"Description"`
			ProductID   []string  `json:"ProductID"`
		} `json:"Threats"`
		CVSSScoreSets []struct {
			BaseScore float64  `json:"BaseScore"`
			ProductID []string `json:"ProductID"`
		} `json:"CVSSScoreSets"`
		Remediations []struct {
			Type        flexInt   `json:"Type"`
			SubType     string    `json:"SubType"`
			Description cvrfValue `json:"Description"`
			FixedBuild  string    `json:"FixedBuild"`
			ProductID   []string  `json:"ProductID"`
		} `json:"Remediations"`
	} `json:"Vulnerability"`
}

var (
	kbRe    = regexp.MustCompile(`^(?i:KB)?([0-9]{6,8})$`)
	docIDRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,24}$`)
	buildRe = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,6}\.[0-9]{1,6}$`)
)

// parseCVRF reads a CVRF document and keeps the fixes of Windows
// products: product name -> rows.
func parseCVRF(b []byte, docID string) (map[string][]msrcRow, string, error) {
	var doc cvrfDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, "", fmt.Errorf("it is not the CVRF JSON Microsoft publishes: %w", err)
	}
	names := map[string]string{}
	for _, p := range doc.ProductTree.FullProductName {
		names[p.ProductID] = strings.TrimSpace(p.Value)
	}
	var walk func(bs []cvrfBranch, depth int)
	walk = func(bs []cvrfBranch, depth int) {
		if depth > 16 {
			return
		}
		for _, br := range bs {
			if br.ProductID != "" && names[br.ProductID] == "" {
				names[br.ProductID] = strings.TrimSpace(br.Value)
			}
			walk(br.Items, depth+1)
		}
	}
	walk(doc.ProductTree.Branch, 0)
	out := map[string][]msrcRow{}
	for _, v := range doc.Vulnerability {
		id := strings.ToUpper(strings.TrimSpace(v.CVE))
		if _, ok := cveKey(id); !ok {
			continue
		}
		sev := map[string]string{}
		for _, t := range v.Threats {
			if t.Type != 3 {
				continue
			}
			for _, p := range t.ProductID {
				sev[p] = msrcSeverity(t.Description.Value)
			}
		}
		cvss := map[string]float64{}
		for _, s := range v.CVSSScoreSets {
			if s.BaseScore < 0 || s.BaseScore > 10 {
				continue
			}
			for _, p := range s.ProductID {
				cvss[p] = s.BaseScore
			}
		}
		for _, r := range v.Remediations {
			if r.Type != 2 && !strings.EqualFold(r.SubType, "Security Update") {
				continue
			}
			m := kbRe.FindStringSubmatch(strings.TrimSpace(r.Description.Value))
			if m == nil {
				continue
			}
			build := strings.TrimSpace(r.FixedBuild)
			if !buildRe.MatchString(build) {
				build = ""
			}
			for _, p := range r.ProductID {
				name := names[p]
				if name == "" || !strings.Contains(strings.ToLower(name), "windows") || len(name) > 200 {
					continue
				}
				out[name] = append(out[name], msrcRow{CVE: id, KB: "KB" + m[1], Build: build, Sev: sev[p], CVSS: cvss[p],
					Title: short(strings.TrimSpace(v.Title.Value), 200), Doc: docID})
			}
		}
	}
	return out, short(doc.DocumentTracking.CurrentReleaseDate, 40), nil
}

// msrcSeverity puts Microsoft's rating on Vigil's scale.
func msrcSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "important":
		return "high"
	case "moderate":
		return "medium"
	case "low":
		return "low"
	}
	return ""
}

func (d *DB) syncMSRC(ctx context.Context) error {
	loc := d.cfg.MSRC
	if strings.EqualFold(loc, Off) {
		return nil
	}
	n, err := d.msrcSync(ctx, loc)
	if err != nil {
		err = fmt.Errorf("could not sync Microsoft's security updates from %s: %w", redact(loc), err)
	}
	d.record(srcMSRC, loc, n, err, nil)
	return err
}

// msrcSync fetches the documents of the last months that are new or
// changed, then rebuilds the product files. A document that fails keeps
// its last copy.
func (d *DB) msrcSync(ctx context.Context, loc string) (int, error) {
	local, isDir := isLocal(loc)
	listSrc := strings.TrimRight(loc, "/") + "/updates"
	if isDir {
		listSrc = filepath.Join(local, "updates.json")
	}
	hdr := map[string]string{"Accept": "application/json"}
	b, err := d.fetchBytes(ctx, listSrc, maxMSRCList, hdr)
	if err != nil {
		return 0, err
	}
	var list cvrfUpdates
	if err := json.Unmarshal(b, &list); err != nil {
		return 0, fmt.Errorf("the list of updates is not the JSON Microsoft publishes: %w", err)
	}
	cutoff := d.cfg.Now().AddDate(0, -d.cfg.MSRCMonths, 0)
	docsDir := d.path("msrc", "docs")
	if err := os.MkdirAll(docsDir, 0o700); err != nil {
		return 0, err
	}
	keep := map[string]bool{}
	var errs []error
	for _, u := range list.Value {
		if !docIDRe.MatchString(u.ID) {
			continue
		}
		released, err := time.Parse(time.RFC3339, u.InitialReleaseDate)
		if err != nil {
			released, err = time.Parse("2006-Jan", u.ID)
		}
		if err != nil || released.Before(cutoff) {
			continue
		}
		keep[u.ID+".json.gz"] = true
		p := filepath.Join(docsDir, u.ID+".json.gz")
		var old msrcDocFile
		if readGzJSON(p, &old, maxMSRCFile) == nil && old.Current != "" && old.Current == u.CurrentReleaseDate {
			continue
		}
		src := strings.TrimRight(loc, "/") + "/cvrf/" + url.PathEscape(u.ID)
		if isDir {
			src = filepath.Join(local, u.ID+".json")
		}
		raw, err := d.fetchBytes(ctx, src, maxCVRFDoc, hdr)
		if err != nil {
			errs = append(errs, fmt.Errorf("document %s: %w", u.ID, err))
			continue
		}
		rows, _, err := parseCVRF(raw, u.ID)
		if err != nil {
			errs = append(errs, fmt.Errorf("document %s: %w", u.ID, err))
			continue
		}
		if err := writeGzJSON(p, msrcDocFile{ID: u.ID, Current: u.CurrentReleaseDate, Products: rows}); err != nil {
			return 0, err
		}
	}
	if len(keep) == 0 {
		return 0, fmt.Errorf("the list names no updates of the last %d months", d.cfg.MSRCMonths)
	}
	ents, _ := os.ReadDir(docsDir)
	for _, e := range ents {
		if !keep[e.Name()] {
			os.Remove(filepath.Join(docsDir, e.Name()))
		}
	}
	n, err := d.msrcBuild(docsDir)
	if err != nil {
		return 0, err
	}
	return n, errors.Join(errs...)
}

// msrcBuild writes one file per product from the documents, and the index.
func (d *DB) msrcBuild(docsDir string) (int, error) {
	ents, err := os.ReadDir(docsDir)
	if err != nil {
		return 0, err
	}
	all := map[string][]msrcRow{}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json.gz") {
			continue
		}
		var doc msrcDocFile
		if err := readGzJSON(filepath.Join(docsDir, e.Name()), &doc, maxMSRCFile); err != nil {
			return 0, err
		}
		for name, rows := range doc.Products {
			all[name] = append(all[name], rows...)
		}
	}
	prodDir := d.path("msrc", "products")
	if err := os.MkdirAll(prodDir, 0o700); err != nil {
		return 0, err
	}
	idx := msrcIndex{Products: map[string]string{}}
	cves := map[string]bool{}
	for name, rows := range all {
		h := sha256.Sum256([]byte(strings.ToLower(name)))
		file := hex.EncodeToString(h[:12]) + ".json.gz"
		if err := writeGzJSON(filepath.Join(prodDir, file), rows); err != nil {
			return 0, err
		}
		idx.Products[name] = file
		for _, r := range rows {
			cves[r.CVE] = true
		}
	}
	if err := writeGzJSON(d.path("msrc", "index.json.gz"), idx); err != nil {
		return 0, err
	}
	// Remove the files of products no longer listed.
	used := map[string]bool{}
	for _, f := range idx.Products {
		used[f] = true
	}
	files, _ := os.ReadDir(prodDir)
	for _, f := range files {
		if !used[f.Name()] {
			os.Remove(filepath.Join(prodDir, f.Name()))
		}
	}
	d.msrc.mu.Lock()
	d.msrc.index, d.msrc.rows = &idx, nil
	d.msrc.mu.Unlock()
	return len(cves), nil
}

// msrcProduct returns the rows of a product, by name in any case, and
// the name as Microsoft writes it.
func (d *DB) msrcProduct(name string) ([]msrcRow, string, bool, error) {
	c := &d.msrc
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.index == nil {
		var idx msrcIndex
		if err := readGzJSON(d.path("msrc", "index.json.gz"), &idx, maxMSRCFile); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, "", false, fmt.Errorf("%w (Microsoft security updates)", ErrNotSynced)
			}
			return nil, "", false, err
		}
		c.index = &idx
	}
	for n, file := range c.index.Products {
		if !strings.EqualFold(n, name) {
			continue
		}
		if rows, ok := c.rows[n]; ok {
			return rows, n, true, nil
		}
		var rows []msrcRow
		if err := readGzJSON(d.path("msrc", "products", file), &rows, maxMSRCFile); err != nil {
			return nil, "", false, err
		}
		if c.rows == nil {
			c.rows = map[string][]msrcRow{}
		}
		c.rows[n] = rows
		return rows, n, true, nil
	}
	return nil, "", false, nil
}

// Windows releases by build number: client version names and the server
// year.
var (
	win10Versions = map[int]string{10240: "", 10586: "1511", 14393: "1607", 15063: "1703", 16299: "1709", 17134: "1803",
		17763: "1809", 18362: "1903", 18363: "1909", 19041: "2004", 19042: "20H2", 19043: "21H1", 19044: "21H2", 19045: "22H2"}
	win11Versions  = map[int]string{22000: "21H2", 22621: "22H2", 22631: "23H2", 26100: "24H2", 26200: "25H2"}
	serverVersions = map[int]string{14393: "2016", 17763: "2019", 20348: "2022", 26100: "2025"}
)

// parseBuild reads 10.0.22631.4460 (or 22631.4460).
func parseBuild(s string) ([4]int, bool) {
	var out [4]int
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) == 2 {
		parts = append([]string{"10", "0"}, parts...)
	}
	if len(parts) != 4 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 999999 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func compareBuild(a, b [4]int) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// windowsProductNames are the names Microsoft gives a Windows host's
// product, most likely first. It is conservative: a product or build it
// does not know gives none.
func windowsProductNames(inv *model.Inventory, build [4]int) []string {
	product := strings.ToLower(inv.WindowsProduct)
	arch := "x64"
	switch a := strings.ToLower(inv.Arch); {
	case strings.Contains(a, "arm"):
		arch = "ARM64"
	case a == "x86" || a == "386" || a == "i386" || a == "i686" || strings.Contains(a, "32"):
		arch = "32-bit"
	}
	b := build[2]
	if strings.Contains(product, "server") {
		year, ok := serverVersions[b]
		if !ok {
			return nil
		}
		base := "Windows Server " + year
		return []string{base, base + " (Server Core installation)"}
	}
	family, ver := "", ""
	if v, ok := win11Versions[b]; ok {
		// Windows 11 still names itself Windows 10 in the registry.
		family, ver = "Windows 11", v
	} else if v, ok := win10Versions[b]; ok {
		family, ver = "Windows 10", v
	} else {
		return nil
	}
	if !strings.Contains(product, "windows") {
		return nil
	}
	suffix := " for " + arch + "-based Systems"
	if arch == "32-bit" {
		suffix = " for 32-bit Systems"
	}
	if ver == "" {
		return []string{family + suffix}
	}
	return []string{family + " Version " + ver + suffix, family + " version " + ver + suffix}
}

// WindowsVulns matches a Windows inventory to Microsoft's security
// updates. A CVE applies when none of its fixing KBs is installed and the
// host's build is older than the build the fix brings (a later cumulative
// update raises the build, so it counts as installed). A product it cannot
// match returns ErrNotCovered, never a guess.
func (d *DB) WindowsVulns(ctx context.Context, inv *model.Inventory) ([]model.PackageVuln, error) {
	if inv == nil || inv.OS != "windows" {
		return nil, nil
	}
	if strings.EqualFold(d.cfg.MSRC, Off) {
		return nil, fmt.Errorf("%w: Microsoft security updates are turned off", ErrNotSynced)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	build, ok := parseBuild(inv.WindowsBuild)
	if !ok {
		return nil, fmt.Errorf("%w: the Windows build %q is not major.minor.build.revision", ErrNotCovered, short(inv.WindowsBuild, 40))
	}
	var rows []msrcRow
	product := ""
	for _, name := range windowsProductNames(inv, build) {
		r, n, found, err := d.msrcProduct(name)
		if err != nil {
			return nil, err
		}
		if found {
			rows, product = r, n
			break
		}
	}
	if product == "" {
		return nil, fmt.Errorf("%w: could not match %q build %s to a product in Microsoft's security updates",
			ErrNotCovered, short(inv.WindowsProduct, 80), short(inv.WindowsBuild, 40))
	}
	installed := map[string]bool{}
	for _, kb := range inv.KBs {
		if m := kbRe.FindStringSubmatch(strings.TrimSpace(kb)); m != nil {
			installed["KB"+m[1]] = true
		}
	}
	type fix struct {
		row   msrcRow
		build [4]int
	}
	byCVE := map[string][]fix{}
	var order []string
	for _, r := range rows {
		f := fix{row: r}
		if r.Build != "" {
			b, ok := parseBuild(r.Build)
			if !ok || b[2] != build[2] {
				// A fix for another release of the product: not this
				// host's.
				continue
			}
			f.build = b
		}
		if _, ok := byCVE[r.CVE]; !ok {
			order = append(order, r.CVE)
		}
		byCVE[r.CVE] = append(byCVE[r.CVE], f)
	}
	var out []model.PackageVuln
	for _, cve := range order {
		fixes := byCVE[cve]
		fixed := false
		var best *fix
		for i := range fixes {
			f := &fixes[i]
			if installed[f.row.KB] || (f.row.Build != "" && compareBuild(build, f.build) >= 0) {
				fixed = true
				break
			}
			// The first update that fixes it is the one to name.
			if f.row.Build != "" && (best == nil || compareBuild(f.build, best.build) < 0) {
				best = f
			}
		}
		if fixed || best == nil {
			continue
		}
		r := best.row
		sev := r.Sev
		if sev == "" {
			sev = "unknown"
		}
		out = append(out, model.PackageVuln{CVE: cve, Package: product, Installed: inv.WindowsBuild, Fixed: r.KB,
			Advisory: r.KB, Source: "microsoft", Severity: sev, CVSS: r.CVSS,
			Summary: strings.TrimSpace(r.Title + " (fixed in build " + r.Build + ", " + r.Doc + " updates)")})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CVSS != out[j].CVSS {
			return out[i].CVSS > out[j].CVSS
		}
		return out[i].CVE > out[j].CVE
	})
	return out, nil
}
