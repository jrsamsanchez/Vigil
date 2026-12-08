// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package credscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// The parsers read what a host answers, which whoever controls the host
// chooses: they must never panic, and must keep only clean fields.

func seed(f *testing.F, names ...string) {
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join("testdata", n))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte{})
	f.Add([]byte("\x00\xff\t\t\t\t\n"))
}

func checkPackages(t *testing.T, pkgs []model.Package) {
	t.Helper()
	checkPkgs(t, pkgs, true)
}

func checkPkgs(t *testing.T, pkgs []model.Package, needVersion bool) {
	t.Helper()
	if len(pkgs) > maxPackages {
		t.Fatalf("%d packages", len(pkgs))
	}
	for _, p := range pkgs {
		for _, s := range []string{p.Name, p.Source, p.Version, p.Arch, p.Vendor} {
			if len(s) > maxField || !utf8.ValidString(s) || strings.ContainsAny(s, "\x00\n\r\t") {
				t.Fatalf("unclean field %q in %+v", s, p)
			}
		}
		if p.Name == "" || needVersion && p.Version == "" {
			t.Fatalf("package without name or version: %+v", p)
		}
	}
}

func FuzzParseDpkg(f *testing.F) {
	seed(f, "ubuntu-dpkg.txt")
	f.Fuzz(func(t *testing.T, b []byte) { checkPackages(t, parseDpkg(b)) })
}

func FuzzParseRPM(f *testing.F) {
	seed(f, "rocky-rpm.txt")
	f.Fuzz(func(t *testing.T, b []byte) {
		pkgs := parseRPM(b)
		checkPackages(t, pkgs)
		for _, p := range pkgs {
			if strings.HasPrefix(p.Version, "0:") {
				t.Fatalf("epoch 0 kept: %q", p.Version)
			}
		}
	})
}

func FuzzParseApk(f *testing.F) {
	seed(f, "alpine-installed")
	f.Fuzz(func(t *testing.T, b []byte) { checkPackages(t, parseApk(b)) })
}

func FuzzParseBrew(f *testing.F) {
	seed(f, "macos-brew.txt")
	f.Fuzz(func(t *testing.T, b []byte) { checkPackages(t, parseBrew(b)) })
}

func FuzzParseOSRelease(f *testing.F) {
	seed(f, "ubuntu-os-release", "rocky-os-release", "alpine-os-release")
	f.Add([]byte(`NAME="a\"b\\c"` + "\nID='x'\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		m := parseOSRelease(b)
		if len(m) > 64 {
			t.Fatalf("%d keys", len(m))
		}
		for k, v := range m {
			if v == "" || len(v) > maxField || !utf8.ValidString(v) || strings.ContainsAny(v, "\x00\n\r") || strings.ContainsAny(k, "= \n") {
				t.Fatalf("bad entry %q=%q", k, v)
			}
		}
	})
}

func FuzzParseWindows(f *testing.F) {
	seed(f, "windows.json")
	f.Add([]byte(`{"current_build":"9600","hotfixes":"KB1234567","software":{"name":"x"}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		inv, err := parseWindows(b)
		if err != nil {
			return
		}
		checkPkgs(t, inv.Packages, false) // Windows software may have no version
		parts := strings.Split(inv.WindowsBuild, ".")
		if len(parts) != 4 {
			t.Fatalf("WindowsBuild %q", inv.WindowsBuild)
		}
		for _, p := range parts {
			if p == "" || strings.Trim(p, "0123456789") != "" {
				t.Fatalf("WindowsBuild %q", inv.WindowsBuild)
			}
		}
		for _, kb := range inv.KBs {
			if !kbRE.MatchString(kb) {
				t.Fatalf("KB %q", kb)
			}
		}
	})
}
