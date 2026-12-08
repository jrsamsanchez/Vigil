// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package scope

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return f[host], nil
}

func TestExpandInsideScope(t *testing.T) {
	a, err := New([]string{"192.0.2.0/24", "198.51.100.7"}, []string{"*.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	r := fakeResolver{"web.example.com": {netip.MustParseAddr("192.0.2.80")}}
	ts, err := a.Expand(context.Background(), r, []string{"192.0.2.0/30", "198.51.100.7", "web.example.com", "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range ts {
		got = append(got, x.String())
	}
	want := "192.0.2.0 192.0.2.1 192.0.2.2 192.0.2.3 198.51.100.7 web.example.com (192.0.2.80)"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %q, want %q", strings.Join(got, " "), want)
	}
}

func TestExpandRefusesOutsideScope(t *testing.T) {
	a, _ := New([]string{"192.0.2.0/24"}, []string{"example.com"})
	r := fakeResolver{"example.com": {netip.MustParseAddr("203.0.113.5")}}
	for _, target := range []string{"192.0.3.1", "192.0.2.0/23", "other.example.org", "example.com", "sub.example.com"} {
		if _, err := a.Expand(context.Background(), r, []string{target}); err == nil {
			t.Errorf("%s: scanned outside the scope", target)
		}
	}
}

func TestExpandRefusesHugeNetworks(t *testing.T) {
	a, _ := New([]string{"10.0.0.0/8", "2001:db8::/32"}, nil)
	for _, target := range []string{"10.0.0.0/15", "2001:db8::/111"} {
		if _, err := a.Expand(context.Background(), nil, []string{target}); err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Errorf("%s: got %v, want a size error", target, err)
		}
	}
	if ts, err := a.Expand(context.Background(), nil, []string{"2001:db8::/126"}); err != nil || len(ts) != 4 {
		t.Errorf("IPv6 /126: %v, %d targets", err, len(ts))
	}
}

func TestEmptyAllowlistRefused(t *testing.T) {
	if _, err := New(nil, nil); err == nil {
		t.Fatal("an empty allowlist was accepted")
	}
	if _, err := New([]string{"192.0.2.0/24"}, []string{"*"}); err == nil {
		t.Fatal("a wildcard-everything domain was accepted")
	}
}

func TestWildcardDomain(t *testing.T) {
	a, _ := New([]string{"192.0.2.0/24"}, []string{"*.example.com"})
	for host, want := range map[string]bool{"a.example.com": true, "A.B.Example.COM.": true, "example.com": false, "badexample.com": false} {
		if got := a.AllowsDomain(host); got != want {
			t.Errorf("%s: got %v, want %v", host, got, want)
		}
	}
}

func FuzzExpand(f *testing.F) {
	a, _ := New([]string{"192.0.2.0/24", "2001:db8::/120"}, []string{"*.example.com"})
	for _, s := range []string{"192.0.2.1", "192.0.2.0/28", "::1", "2001:db8::/124", "x.example.com", "", "1.2.3.4/0"} {
		f.Add(s)
	}
	r := fakeResolver{}
	f.Fuzz(func(t *testing.T, s string) {
		ts, err := a.Expand(context.Background(), r, []string{s})
		if err != nil {
			return
		}
		for _, x := range ts {
			if !a.AllowsIP(x.Addr) {
				t.Fatalf("%q expanded to %s outside the scope", s, x.Addr)
			}
		}
	})
}

// Regression: a misspelled key in the scope file must not be ignored.
func TestLoadRefusesUnknownKeys(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"typo.yaml":       "networks: [192.0.2.0/24]\nexclude: [192.0.2.1]\n",
		"misspelled.yaml": "netwroks: [192.0.2.0/24]\n",
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Errorf("%s: unknown key accepted", name)
		}
	}
	p := filepath.Join(dir, "ok.yaml")
	os.WriteFile(p, []byte("networks: [192.0.2.0/24]\ndomains: [example.com]\n"), 0o600)
	if _, err := Load(p); err != nil {
		t.Fatalf("valid file refused: %v", err)
	}
}

// Regression: names are only scanned at addresses the scope lists, so an
// in-scope name that resolves to loopback, a cloud metadata address or
// someone else's network is refused.
func TestNamesMustResolveInsideNetworks(t *testing.T) {
	if _, err := New(nil, []string{"example.com"}); err == nil {
		t.Fatal("a domain-only scope was accepted")
	}
	a, _ := New([]string{"192.0.2.0/24"}, []string{"*.example.com"})
	r := fakeResolver{
		"lo.example.com":    {netip.MustParseAddr("127.0.0.1")},
		"meta.example.com":  {netip.MustParseAddr("169.254.169.254")},
		"cdn.example.com":   {netip.MustParseAddr("203.0.113.9")},
		"mixed.example.com": {netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("10.0.0.5")},
		"ok.example.com":    {netip.MustParseAddr("192.0.2.6")},
	}
	for _, name := range []string{"lo.example.com", "meta.example.com", "cdn.example.com", "mixed.example.com"} {
		if _, err := a.Expand(context.Background(), r, []string{name}); err == nil {
			t.Errorf("%s: scanned an address outside the scope", name)
		}
	}
	if ts, err := a.Expand(context.Background(), r, []string{"ok.example.com"}); err != nil || len(ts) != 1 {
		t.Fatalf("ok.example.com: %v %v", ts, err)
	}
}
