// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package credscan

import (
	"bufio"
	"bytes"
	"strings"
	"unicode/utf8"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// The parsers below read what hosts answer, which an attacker who owns a
// host controls: they never fail on odd input, cap what they keep, and
// drop fields that are not plain text.

const (
	maxPackages = 200_000
	maxField    = 512
)

// clean returns s as a valid, trimmed, single-line field of at most
// maxField bytes, or "" if it holds control characters.
func clean(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxField || !utf8.ValidString(s) {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return s
}

func lines(b []byte) *bufio.Scanner {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	return sc
}

// parseOSRelease reads /etc/os-release: KEY=value lines, values
// optionally quoted, with shell escapes in double quotes.
func parseOSRelease(b []byte) map[string]string {
	out := map[string]string{}
	sc := lines(b)
	for sc.Scan() && len(out) < 64 {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || k == "" || strings.ContainsFunc(k, func(r rune) bool {
			return (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_'
		}) {
			continue
		}
		v = strings.TrimSpace(v)
		switch {
		case len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"':
			v = v[1 : len(v)-1]
			var sb strings.Builder
			for i := 0; i < len(v); i++ {
				if v[i] == '\\' && i+1 < len(v) && strings.IndexByte("\"\\$`", v[i+1]) >= 0 {
					i++
				}
				sb.WriteByte(v[i])
			}
			v = sb.String()
		case len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'':
			v = v[1 : len(v)-1]
		}
		if v = clean(v); v != "" {
			out[k] = v
		}
	}
	return out
}

// sourceName strips the version dpkg adds to Source when it differs from
// the binary package's: "openssl (3.0.11-1)" is openssl.
func sourceName(s string) string {
	if i := strings.IndexByte(s, ' '); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// parseDpkg reads dpkg-query -W -f='${Package}\t${Source}\t${Version}\t${Architecture}\t${Status}\n',
// keeping only packages whose status is "install ok installed".
func parseDpkg(b []byte) []model.Package {
	var out []model.Package
	sc := lines(b)
	for sc.Scan() && len(out) < maxPackages {
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 5 || strings.TrimSpace(f[4]) != "install ok installed" {
			continue
		}
		name, src, ver, arch := clean(f[0]), clean(sourceName(f[1])), clean(f[2]), clean(f[3])
		if name == "" || ver == "" {
			continue
		}
		if src == name {
			src = ""
		}
		out = append(out, model.Package{Name: name, Source: src, Version: ver, Arch: arch, Format: "deb"})
	}
	return out
}

// rpmSourceName is the name of a source RPM: openssh of
// openssh-8.0p1-19.el8_8.src.rpm. It matches Signalith's.
func rpmSourceName(src string) string {
	s := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(src), ".rpm"), ".src")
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

// rpmVersion checks an EPOCHNUM:VERSION-RELEASE value and drops an epoch
// of 0. It refuses anything else: a missing or non-numeric epoch, a
// second colon, or an empty or "(none)" version.
func rpmVersion(v string) (string, bool) {
	epoch, rest, found := strings.Cut(v, ":")
	if !found || epoch == "" || rest == "" || strings.Contains(rest, ":") || strings.HasPrefix(rest, "(none)") {
		return "", false
	}
	for i := 0; i < len(epoch); i++ {
		if epoch[i] < '0' || epoch[i] > '9' {
			return "", false
		}
	}
	if strings.TrimLeft(epoch, "0") == "" {
		return rest, true
	}
	return v, true
}

// parseRPM reads rpm -qa --qf '%{NAME}\t%{SOURCERPM}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n'.
// An epoch of 0 is dropped, as Signalith and the advisories write
// versions (2:8.7p1-38.el9, but 8.7p1-38.el9 with no epoch). The
// gpg-pubkey entries are signing keys, not software, and are skipped.
func parseRPM(b []byte) []model.Package {
	var out []model.Package
	sc := lines(b)
	for sc.Scan() && len(out) < maxPackages {
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 4 {
			continue
		}
		name, ver, arch := clean(f[0]), clean(f[2]), clean(f[3])
		if name == "" || name == "gpg-pubkey" || ver == "" {
			continue
		}
		ver, ok := rpmVersion(ver)
		if !ok {
			continue
		}
		if arch == "(none)" {
			arch = ""
		}
		src := clean(rpmSourceName(f[1]))
		if src == name {
			src = ""
		}
		out = append(out, model.Package{Name: name, Source: src, Version: ver, Arch: arch, Format: "rpm"})
	}
	return out
}

// parseApk reads /lib/apk/db/installed: one block per package, separated
// by a blank line, with P: name, V: version, A: arch and o: origin (the
// source package, which secdb advisories name).
func parseApk(b []byte) []model.Package {
	var out []model.Package
	var cur model.Package
	flush := func() {
		if cur.Name != "" && cur.Version != "" && len(out) < maxPackages {
			if cur.Source == cur.Name {
				cur.Source = ""
			}
			cur.Format = "apk"
			out = append(out, cur)
		}
		cur = model.Package{}
	}
	sc := lines(b)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		v := clean(line[2:])
		switch line[0] {
		case 'P':
			cur.Name = v
		case 'V':
			cur.Version = v
		case 'A':
			cur.Arch = v
		case 'o':
			cur.Source = v
		}
	}
	flush()
	return out
}

// parseSwVers reads macOS's sw_vers: "ProductName:\tmacOS" lines.
func parseSwVers(b []byte) (name, version, build string) {
	sc := lines(b)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = clean(v)
		switch strings.TrimSpace(k) {
		case "ProductName":
			name = v
		case "ProductVersion":
			version = v
		case "BuildVersion":
			build = v
		}
	}
	return name, version, build
}

// parseBrew reads brew list --versions: "name 1.2.3 1.2.4". Each version
// installed is a package.
func parseBrew(b []byte) []model.Package {
	var out []model.Package
	sc := lines(b)
	for sc.Scan() && len(out) < maxPackages {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		name := clean(f[0])
		if name == "" {
			continue
		}
		for _, v := range f[1:] {
			if v = clean(v); v != "" && len(out) < maxPackages {
				out = append(out, model.Package{Name: name, Version: v, Format: "brew"})
			}
		}
	}
	return out
}
