// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jrsamsanchez/vigil/internal/model"
)

//go:embed eol/*.yaml
var eolFiles embed.FS

// eolProduct is one product's end of support dates.
type eolProduct struct {
	Product string      `yaml:"product"`
	Source  string      `yaml:"source"`
	Series  []eolSeries `yaml:"series"`
	re      *regexp.Regexp
}

type eolSeries struct {
	Version string `yaml:"version"`
	Below   string `yaml:"below"` // the series ends before this version (Exchange 2019 vs SE)
	Name    string `yaml:"name"`
	Ended   string `yaml:"ended"` // YYYY-MM-DD
	ended   time.Time
}

var eolData = mustLoadEOL()

func mustLoadEOL() []eolProduct {
	names, _ := fs.Glob(eolFiles, "eol/*.yaml")
	var out []eolProduct
	for _, n := range names {
		b, _ := eolFiles.ReadFile(n)
		ps, err := parseEOL(b)
		if err != nil {
			panic("vigil: " + n + ": " + err.Error())
		}
		out = append(out, ps...)
	}
	return out
}

func parseEOL(b []byte) ([]eolProduct, error) {
	var ps []eolProduct
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&ps); err != nil {
		return nil, err
	}
	for i := range ps {
		re, err := regexp.Compile(ps[i].Product)
		if err != nil {
			return nil, err
		}
		ps[i].re = re
		for j := range ps[i].Series {
			s := &ps[i].Series[j]
			t, err := time.Parse("2006-01-02", s.Ended)
			if err != nil || s.Version == "" {
				return nil, fmt.Errorf("%s %s: needs version and ended as YYYY-MM-DD", ps[i].Product, s.Version)
			}
			s.ended = t
		}
	}
	return ps, nil
}

// inSeries reports whether version belongs to series: "8.1" holds 8.1,
// 8.1.27 and 8.1a, but not 8.10.
func inSeries(version, series string) bool {
	if !strings.HasPrefix(version, series) {
		return false
	}
	rest := version[len(series):]
	return rest == "" || rest[0] == '.' || rest[0] == '-' || rest[0] == 'p' || (rest[0] >= 'a' && rest[0] <= 'z')
}

// compareDotted compares dotted numeric versions; other text is ignored.
func compareDotted(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(strings.TrimRight(pa[i], "abcdefghijklmnopqrstuvwxyz-"))
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(strings.TrimRight(pb[i], "abcdefghijklmnopqrstuvwxyz-"))
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// EndOfLife returns the series of product and version whose support had
// ended by now, if any.
func EndOfLife(product, version string, now time.Time) (name, ended, source string, ok bool) {
	if version == "" {
		return "", "", "", false
	}
	for _, p := range eolData {
		if !p.re.MatchString(product) {
			continue
		}
		for _, s := range p.Series {
			if !inSeries(version, s.Version) || (s.Below != "" && compareDotted(version, s.Below) >= 0) {
				continue
			}
			if now.Before(s.ended) {
				return "", "", "", false
			}
			name = s.Name
			if name == "" {
				name = product + " " + s.Version
			}
			return name, s.Ended, p.Source, true
		}
	}
	return "", "", "", false
}

func eolFinding(name, version, ended, source, what string) model.Finding {
	return model.Finding{
		Severity:   model.SevHigh,
		CVSS:       7.5,
		Confidence: model.ConfidenceVersion,
		Title:      name + " is past its end of support",
		Evidence:   what + " " + version + "; support ended " + ended,
		Remediation: "Upgrade to a supported release: the vendor no longer fixes vulnerabilities in " + name +
			", so new flaws stay open and may not even be listed as CVEs for it. Dates: " + source + ".",
	}
}

// endOfLife reports the main product and components of a service whose
// release is past its end of support.
func endOfLife(_ context.Context, s *model.Service, env Env) []model.Finding {
	type sw struct{ product, version string }
	list := []sw{{s.Product, s.Version}}
	for _, c := range s.Components {
		list = append(list, sw{c.Product, c.Version})
	}
	var out []model.Finding
	seen := map[string]bool{}
	for _, x := range list {
		name, ended, source, ok := EndOfLife(x.product, x.version, env.Now)
		if !ok || seen[name] {
			continue
		}
		seen[name] = true
		f := eolFinding(name, x.version, ended, source, x.product)
		f.ID = "vigil-eol-" + slug(x.product)
		f.Product, f.Version = x.product, x.version
		out = append(out, f)
	}
	return out
}

// OSEndOfLife reports an operating system a host revealed without a login
// ("Ubuntu 18.04", "Windows Server 2012 R2", or a Windows build such as
// "10.0.19045") once its support has ended.
func OSEndOfLife(osName, windowsBuild string, now time.Time) (model.Finding, bool) {
	var product, version, what string
	switch {
	case windowsBuild != "":
		product, version, what = "Windows build", windowsBuild, "Windows build"
	case strings.HasPrefix(osName, "Windows Server "):
		product, what = "Windows Server", "Windows Server"
		version, _, _ = strings.Cut(strings.TrimPrefix(osName, "Windows Server "), " ")
	default:
		p, v, ok := strings.Cut(osName, " ")
		if !ok {
			return model.Finding{}, false
		}
		product, version, what = p, v, p
	}
	name, ended, source, ok := EndOfLife(product, version, now)
	if !ok {
		return model.Finding{}, false
	}
	f := eolFinding(name, version, ended, source, what)
	f.ID = "vigil-eol-os"
	f.Product, f.Version = name, version
	f.Remediation = "Upgrade the operating system to a supported release: " + name +
		" no longer gets security updates (paid extended support, such as Ubuntu Pro or Windows ESU, is the only stopgap). Dates: " + source + "."
	return f, true
}

func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}
