// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package vigil_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestWebsiteIsSelfContained checks site/, the project website: it loads
// no script, style, font or image from another host (its
// Content-Security-Policy would block one anyway), and every file it
// points to is there. This is Signalith's rule for signalith.io too.
func TestWebsiteIsSelfContained(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("site", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(page)
	if !strings.Contains(html, `http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self';`) {
		t.Error("site/index.html: keep the Content-Security-Policy that allows scripts from this site only")
	}
	ref := regexp.MustCompile(`<(?:script|link|img|source)\b[^>]*?\s(?:src|href|srcset)="([^"]*)"`)
	for _, m := range ref.FindAllStringSubmatch(html, -1) {
		for _, part := range strings.Split(m[1], ",") {
			u := strings.Fields(strings.TrimSpace(part))
			if len(u) == 0 {
				continue
			}
			p := u[0]
			if strings.HasPrefix(p, "//") || strings.Contains(p, "://") {
				// Canonical and alternate links name the site's own address; anything else is a load from another host.
				if !strings.Contains(m[0], `rel="canonical"`) {
					t.Errorf("site/index.html loads %s from another host; serve a copy from site/ instead", p)
				}
				continue
			}
			if _, err := os.Stat(filepath.Join("site", filepath.FromSlash(p))); err != nil {
				t.Errorf("site/index.html points to %s, which is not in site/", p)
			}
		}
	}
	for _, f := range []string{"robots.txt", "sitemap.xml", "llms.txt", "security.txt", ".well-known/security.txt", "assets/og.png"} {
		if fi, err := os.Stat(filepath.Join("site", filepath.FromSlash(f))); err != nil || fi.Size() == 0 {
			t.Errorf("site/%s is missing or empty", f)
		}
	}
	// The tour switches screenshots by name (site.js), so each needs both sizes.
	for _, m := range regexp.MustCompile(`data-shot="([a-z-]+)"`).FindAllStringSubmatch(html, -1) {
		for _, f := range []string{m[1] + ".webp", m[1] + "-720.webp"} {
			if _, err := os.Stat(filepath.Join("site", "assets", "shots", f)); err != nil {
				t.Errorf("the tour's %q tab needs site/assets/shots/%s", m[1], f)
			}
		}
	}
}
