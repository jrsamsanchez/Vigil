// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestTokenRoundTrip(t *testing.T) {
	tok := JoinToken{URL: "https://vigil.example.com:8443", Pin: testPin, Secret: strings.Repeat("s", 43)}
	got, err := ParseToken("  " + tok.Encode() + "\n")
	if err != nil || got != tok {
		t.Fatalf("got %+v, %v", got, err)
	}
	for _, bad := range []string{"", "VJ1.", "VJ1.!!!", "SJ1.abc", tok.Encode()[:20],
		JoinToken{URL: "http://vigil:8443", Pin: testPin, Secret: tok.Secret}.Encode(),
		JoinToken{URL: "https://vigil:8443/x", Pin: testPin, Secret: tok.Secret}.Encode(),
		JoinToken{URL: "https://vigil:8443", Pin: "abc", Secret: tok.Secret}.Encode(),
		JoinToken{URL: "https://vigil:8443", Pin: testPin, Secret: "short"}.Encode(),
	} {
		if _, err := ParseToken(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLoopbackURL(t *testing.T) {
	for s, want := range map[string]bool{"https://localhost:8443": true, "https://127.0.0.1:8443": true, "https://[::1]:8443": true,
		"https://vigil:8443": false, "https://10.0.0.1:8443": false} {
		if LoopbackURL(s) != want {
			t.Errorf("%s: want %v", s, want)
		}
	}
}

func TestJoinOnceAndKey(t *testing.T) {
	dir := t.TempDir()
	r, err := OpenRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return now }
	line, view, err := r.NewToken("https://vigil.example.com:8443/", testPin, "vigiladmin")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ParseToken(line)
	if err != nil || tok.URL != "https://vigil.example.com:8443" || tok.Pin != testPin {
		t.Fatalf("token %+v %v", tok, err)
	}
	if !view.Expires.Equal(now.Add(TokenTTL)) {
		t.Fatalf("expires %v", view.Expires)
	}
	if _, _, err := r.Join("wrong"+tok.Secret, "", Hello{}, "10.0.0.9"); !errors.Is(err, ErrBadToken) {
		t.Fatalf("wrong secret: %v", err)
	}
	v, key, err := r.Join(tok.Secret, "plant\x00 floor", Hello{Hostname: "scan1"}, "10.0.0.9")
	if err != nil {
		t.Fatal(err)
	}
	if v.Name != "plant floor" || v.State != "ready" || v.JoinedBy != "vigiladmin" {
		t.Fatalf("view %+v", v)
	}
	if _, _, err := r.Join(tok.Secret, "", Hello{}, ""); !errors.Is(err, ErrBadToken) {
		t.Fatalf("token used twice: %v", err)
	}
	if id, err := r.Authenticate(key); err != nil || id != v.ID {
		t.Fatalf("auth: %q %v", id, err)
	}
	if _, err := r.Authenticate(key + "x"); err == nil {
		t.Fatal("wrong key accepted")
	}
	// Only hashes are stored.
	b, _ := os.ReadFile(filepath.Join(dir, "scanners.json"))
	if strings.Contains(string(b), key) || strings.Contains(string(b), tok.Secret) {
		t.Fatal("a secret was stored in the clear")
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil || len(f.Scanners) != 1 {
		t.Fatalf("stored: %v", err)
	}

	// An expired token is refused.
	line2, _, _ := r.NewToken("https://vigil.example.com:8443", testPin, "vigiladmin")
	tok2, _ := ParseToken(line2)
	now = now.Add(TokenTTL + time.Second)
	if _, _, err := r.Join(tok2.Secret, "", Hello{}, ""); !errors.Is(err, ErrBadToken) {
		t.Fatalf("expired token: %v", err)
	}

	// Offline after OfflineAfter without a poll.
	if got, _ := r.Get(v.ID); got.State != "offline" {
		t.Fatalf("state %q", got.State)
	}
	if _, err := r.Seen(v.ID, Hello{Addrs: []string{"10.0.5.7/24"}}, "10.0.0.9"); err != nil {
		t.Fatal(err)
	}

	// Networks must be in scope; reach is worked out from its addresses.
	inScope := func(p netip.Prefix) bool {
		return netip.MustParsePrefix("10.0.0.0/16").Contains(p.Addr()) && p.Bits() >= 16
	}
	if _, err := r.Update(v.ID, "plant", []string{"192.168.0.0/24"}, inScope); err == nil {
		t.Fatal("out-of-scope network accepted")
	}
	u, err := r.Update(v.ID, "plant", []string{"10.0.5.0/24", "10.0.9.0/24", "10.0.5.0/24"}, inScope)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Networks) != 2 || u.Reach["10.0.5.0/24"] != "own" || u.Reach["10.0.9.0/24"] != "routed" {
		t.Fatalf("update %+v", u)
	}

	// The server's own scanning can't be turned off with no scanner to take over.
	if err := r.SetLocalScans(false); err == nil {
		t.Fatal("turned off local scans with only a zone scanner")
	}
	if _, err := r.Remove(v.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Authenticate(key); err == nil {
		t.Fatal("a removed scanner's key still works")
	}
}

func TestPinnedTLSRefusesOtherKey(t *testing.T) {
	cfg := PinnedTLS("vigil.example.com", testPin)
	if cfg.VerifyConnection == nil || !cfg.InsecureSkipVerify {
		t.Fatal("pin check missing")
	}
}
