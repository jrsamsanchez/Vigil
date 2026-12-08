// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jrsamsanchez/vigil/internal/store"
)

// Scanner is a joined scanner as the server keeps it.
type Scanner struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Networks are the scanner's zone: addresses inside them are scanned
	// by it (or another scanner with the same network), never by the
	// server. Empty: it shares the scans of every other network.
	Networks []string  `json:"networks,omitempty"`
	KeyHash  string    `json:"key_hash"`
	Joined   time.Time `json:"joined"`
	JoinedBy string    `json:"joined_by"`

	// What it said on its last poll.
	LastSeen time.Time `json:"last_seen,omitzero"`
	From     string    `json:"from,omitempty"`
	Hello
}

// ScannerView is a scanner as the API shows it: never its key hash.
type ScannerView struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Networks []string  `json:"networks"`
	Joined   time.Time `json:"joined"`
	JoinedBy string    `json:"joined_by"`
	LastSeen time.Time `json:"last_seen,omitzero"`
	From     string    `json:"from,omitempty"`
	Version  string    `json:"version,omitempty"`
	OS       string    `json:"os,omitempty"`
	Arch     string    `json:"arch,omitempty"`
	Hostname string    `json:"hostname,omitempty"`
	Addrs    []string  `json:"addrs,omitempty"`
	Slots    int       `json:"slots"`
	Running  int       `json:"running"`
	// State is ready, busy or offline.
	State string `json:"state"`
	// Reach says, for each of its networks, whether the scanner has an
	// address on it ("own") or reaches it through a router ("routed").
	Reach map[string]string `json:"reach,omitempty"`
}

// pending is a join token that has not been used yet, or was used in the
// last hour (so the Add a scanner dialog can show who used it).
type pending struct {
	ID      string    `json:"id"`
	Hash    string    `json:"hash"`
	By      string    `json:"by"`
	Made    time.Time `json:"made"`
	Expires time.Time `json:"expires"`
	UsedBy  string    `json:"used_by,omitempty"` // scanner ID
	UsedAt  time.Time `json:"used_at,omitzero"`
}

// TokenView is a join token as the API shows it.
type TokenView struct {
	ID      string    `json:"id"`
	By      string    `json:"by"`
	Made    time.Time `json:"made"`
	Expires time.Time `json:"expires"`
	UsedBy  string    `json:"used_by,omitempty"`
	UsedAt  time.Time `json:"used_at,omitzero"`
}

// Settings are the fleet's settings.
type Settings struct {
	// LocalScans: the server also scans what no scanner's zone covers.
	// Turn it off to leave all scanning to scanners. Nil means on.
	LocalScans *bool `json:"local_scans,omitempty"`
	// ServerURL is the address the last join token named.
	ServerURL string `json:"server_url,omitempty"`
}

// ScansLocally reports whether the server takes part in scans.
func (s Settings) ScansLocally() bool { return s.LocalScans == nil || *s.LocalScans }

type file struct {
	Scanners []*Scanner `json:"scanners"`
	Tokens   []*pending `json:"tokens,omitempty"`
	Settings Settings   `json:"settings"`
}

// Registry keeps the joined scanners and join tokens in scanners.json in
// the data folder.
type Registry struct {
	path string
	now  func() time.Time

	mu sync.Mutex
	f  file
}

// MaxScanners is how many scanners may join one server.
const MaxScanners = 500

// OpenRegistry loads dir/scanners.json, if there is one.
func OpenRegistry(dir string) (*Registry, error) {
	r := &Registry{path: filepath.Join(dir, "scanners.json"), now: time.Now}
	b, err := os.ReadFile(r.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &r.f); err != nil {
			return nil, fmt.Errorf("%s: %w", r.path, err)
		}
	}
	return r, nil
}

func (r *Registry) saveLocked() error {
	b, err := json.MarshalIndent(r.f, "", " ")
	if err != nil {
		return err
	}
	return store.WriteFile(r.path, b)
}

// Settings returns the fleet's settings.
func (r *Registry) Settings() Settings {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.f.Settings
}

// SetLocalScans turns the server's own scanning on or off. It can't be
// turned off while no scanner shares out scans: then nothing would scan
// addresses outside every zone.
func (r *Registry) SetLocalScans(on bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !on && !slices.ContainsFunc(r.f.Scanners, func(s *Scanner) bool { return len(s.Networks) == 0 }) {
		return errors.New("add a scanner without networks first: it takes over the scans this server does now")
	}
	r.f.Settings.LocalScans = &on
	return r.saveLocked()
}

// NewToken makes a join token for the server at serverURL with TLS key pin.
func (r *Registry) NewToken(serverURL, pin, by string) (string, TokenView, error) {
	u, err := CheckServerURL(serverURL)
	if err != nil {
		return "", TokenView{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.f.Scanners) >= MaxScanners {
		return "", TokenView{}, fmt.Errorf("%d scanners have joined, the most one server takes", MaxScanners)
	}
	now := r.now().UTC()
	r.pruneLocked(now)
	if len(r.f.Tokens) >= 50 {
		return "", TokenView{}, errors.New("too many join tokens wait to be used; try again in an hour")
	}
	secret := randomSecret(32)
	p := &pending{ID: randomID(), Hash: hashSecret(secret), By: by, Made: now, Expires: now.Add(TokenTTL)}
	r.f.Tokens = append(r.f.Tokens, p)
	r.f.Settings.ServerURL = u
	if err := r.saveLocked(); err != nil {
		return "", TokenView{}, err
	}
	return JoinToken{URL: u, Pin: pin, Secret: secret}.Encode(), p.view(), nil
}

func (p *pending) view() TokenView {
	return TokenView{ID: p.ID, By: p.By, Made: p.Made, Expires: p.Expires, UsedBy: p.UsedBy, UsedAt: p.UsedAt}
}

// pruneLocked forgets tokens that expired, or were used, over an hour ago.
func (r *Registry) pruneLocked(now time.Time) {
	r.f.Tokens = slices.DeleteFunc(r.f.Tokens, func(p *pending) bool {
		end := p.Expires
		if !p.UsedAt.IsZero() {
			end = p.UsedAt
		}
		return now.Sub(end) > time.Hour
	})
}

// ErrBadToken is the one answer to a token that is wrong, used or expired,
// so the answer tells nothing about which.
var ErrBadToken = errors.New("the join token is not valid: it works once, for 60 minutes. Make a new line on the server's Scanners page")

// Join uses a token's secret and adds a scanner. It returns the scanner
// and its key, which is shown only now.
func (r *Registry) Join(secret, name string, h Hello, from string) (ScannerView, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now().UTC()
	hash := hashSecret(secret)
	var tok *pending
	for _, p := range r.f.Tokens {
		if subtle.ConstantTimeCompare([]byte(p.Hash), []byte(hash)) == 1 {
			tok = p
		}
	}
	if tok == nil || tok.UsedBy != "" || now.After(tok.Expires) {
		return ScannerView{}, "", ErrBadToken
	}
	if len(r.f.Scanners) >= MaxScanners {
		return ScannerView{}, "", fmt.Errorf("%d scanners have joined, the most one server takes", MaxScanners)
	}
	name = cleanName(name)
	if name == "" {
		name = cleanName(h.Hostname)
	}
	if name == "" {
		name = "scanner"
	}
	name = r.uniqueNameLocked(name, "")
	id := randomID()
	key := "vsk_" + id + "." + randomSecret(32)
	s := &Scanner{ID: id, Name: name, KeyHash: hashSecret(key), Joined: now, JoinedBy: tok.By, LastSeen: now, From: from, Hello: h}
	s.Running = nil
	tok.UsedBy, tok.UsedAt = id, now
	r.f.Scanners = append(r.f.Scanners, s)
	if err := r.saveLocked(); err != nil {
		r.f.Scanners = r.f.Scanners[:len(r.f.Scanners)-1]
		tok.UsedBy, tok.UsedAt = "", time.Time{}
		return ScannerView{}, "", err
	}
	return r.viewLocked(s, now), key, nil
}

// ErrUnknownScanner answers a key the server doesn't know: a wrong key,
// or a scanner that was removed.
var ErrUnknownScanner = errors.New("this server doesn't know this scanner: it was removed, or joined another server. Join it again with a new line from the Scanners page")

// Authenticate returns the ID of the scanner whose key this is.
func (r *Registry) Authenticate(key string) (string, error) {
	id, _, ok := strings.Cut(strings.TrimPrefix(key, "vsk_"), ".")
	if !ok || !strings.HasPrefix(key, "vsk_") {
		return "", ErrUnknownScanner
	}
	hash := hashSecret(key)
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.f.Scanners {
		if s.ID == id && subtle.ConstantTimeCompare([]byte(s.KeyHash), []byte(hash)) == 1 {
			return s.ID, nil
		}
	}
	return "", ErrUnknownScanner
}

// Seen records a poll. It writes to disk at most once a minute per
// scanner, or when what it said changed.
func (r *Registry) Seen(id string, h Hello, from string) (name string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.findLocked(id)
	if s == nil {
		return "", ErrUnknownScanner
	}
	now := r.now().UTC()
	changed := s.Version != h.Version || s.OS != h.OS || s.Arch != h.Arch || s.Hostname != h.Hostname ||
		!slices.Equal(s.Addrs, h.Addrs) || s.Slots != h.Slots || s.From != from
	stale := now.Sub(s.LastSeen) > time.Minute
	s.Hello, s.LastSeen, s.From = h, now, from
	if changed || stale {
		return s.Name, r.saveLocked()
	}
	return s.Name, nil
}

func (r *Registry) findLocked(id string) *Scanner {
	for _, s := range r.f.Scanners {
		if s.ID == id {
			return s
		}
	}
	return nil
}

// Update changes a scanner's name and networks. Every network must be
// inside the scope (inScope checks that).
func (r *Registry) Update(id, name string, networks []string, inScope func(netip.Prefix) bool) (ScannerView, error) {
	var nets []string
	for _, n := range networks {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		p, err := parsePrefix(n)
		if err != nil {
			return ScannerView{}, err
		}
		if inScope != nil && !inScope(p) {
			return ScannerView{}, fmt.Errorf("%s is not inside the scope: add it on the Scope page first", p)
		}
		if !slices.Contains(nets, p.String()) {
			nets = append(nets, p.String())
		}
	}
	if len(nets) > 256 {
		return ScannerView{}, errors.New("a scanner takes at most 256 networks")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.findLocked(id)
	if s == nil {
		return ScannerView{}, errors.New("no such scanner")
	}
	name = cleanName(name)
	if name == "" {
		return ScannerView{}, errors.New("give the scanner a name")
	}
	if len(nets) > 0 && len(s.Networks) == 0 && !r.f.Settings.ScansLocally() &&
		!slices.ContainsFunc(r.f.Scanners, func(o *Scanner) bool { return o.ID != id && len(o.Networks) == 0 }) {
		return ScannerView{}, errors.New("this is the only scanner that scans networks outside every zone, and this server doesn't scan: turn this server's scanning on first")
	}
	oldName, oldNets := s.Name, s.Networks
	s.Name, s.Networks = r.uniqueNameLocked(name, id), nets
	if err := r.saveLocked(); err != nil {
		s.Name, s.Networks = oldName, oldNets
		return ScannerView{}, err
	}
	return r.viewLocked(s, r.now()), nil
}

// Remove forgets a scanner: its key stops working at once.
func (r *Registry) Remove(id string) (ScannerView, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := slices.IndexFunc(r.f.Scanners, func(s *Scanner) bool { return s.ID == id })
	if i < 0 {
		return ScannerView{}, errors.New("no such scanner")
	}
	s := r.f.Scanners[i]
	if len(s.Networks) == 0 && !r.f.Settings.ScansLocally() &&
		!slices.ContainsFunc(r.f.Scanners, func(o *Scanner) bool { return o.ID != id && len(o.Networks) == 0 }) {
		return ScannerView{}, errors.New("this is the only scanner that scans networks outside every zone, and this server doesn't scan: turn this server's scanning on first")
	}
	v := r.viewLocked(s, r.now())
	r.f.Scanners = slices.Delete(r.f.Scanners, i, i+1)
	if err := r.saveLocked(); err != nil {
		r.f.Scanners = slices.Insert(r.f.Scanners, i, s)
		return ScannerView{}, err
	}
	return v, nil
}

// List returns every scanner, by name, and the join tokens of the last
// hour.
func (r *Registry) List() ([]ScannerView, []TokenView) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	out := make([]ScannerView, 0, len(r.f.Scanners))
	for _, s := range r.f.Scanners {
		out = append(out, r.viewLocked(s, now))
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	r.pruneLocked(now.UTC())
	toks := make([]TokenView, 0, len(r.f.Tokens))
	for _, p := range r.f.Tokens {
		toks = append(toks, p.view())
	}
	return out, toks
}

// Get returns one scanner.
func (r *Registry) Get(id string) (ScannerView, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.findLocked(id)
	if s == nil {
		return ScannerView{}, false
	}
	return r.viewLocked(s, r.now()), true
}

// Online reports whether a scanner polled lately.
func (r *Registry) Online(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.findLocked(id)
	return s != nil && r.now().Sub(s.LastSeen) < OfflineAfter
}

// Worker is a scanner as scans are planned: its ID and its zone.
type Worker struct {
	ID       string
	Networks []netip.Prefix
	Online   bool
}

// Workers returns every scanner as a Worker, and whether the server
// itself scans.
func (r *Registry) Workers() ([]Worker, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	var out []Worker
	for _, s := range r.f.Scanners {
		w := Worker{ID: s.ID, Online: now.Sub(s.LastSeen) < OfflineAfter}
		for _, n := range s.Networks {
			if p, err := parsePrefix(n); err == nil {
				w.Networks = append(w.Networks, p)
			}
		}
		out = append(out, w)
	}
	return out, r.f.Settings.ScansLocally()
}

// Silent returns the scanners that have not polled for OfflineAfter.
func (r *Registry) Silent() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	var out []string
	for _, s := range r.f.Scanners {
		if now.Sub(s.LastSeen) >= OfflineAfter {
			out = append(out, s.ID)
		}
	}
	return out
}

func (r *Registry) viewLocked(s *Scanner, now time.Time) ScannerView {
	v := ScannerView{ID: s.ID, Name: s.Name, Networks: s.Networks, Joined: s.Joined, JoinedBy: s.JoinedBy, LastSeen: s.LastSeen,
		From: s.From, Version: s.Version, OS: s.OS, Arch: s.Arch, Hostname: s.Hostname, Addrs: s.Addrs, Slots: s.Slots, Running: len(s.Running)}
	if v.Networks == nil {
		v.Networks = []string{}
	}
	switch {
	case now.Sub(s.LastSeen) >= OfflineAfter:
		v.State = "offline"
	case len(s.Running) > 0:
		v.State = "busy"
	default:
		v.State = "ready"
	}
	if len(s.Networks) > 0 {
		v.Reach = map[string]string{}
		var own []netip.Prefix
		for _, a := range s.Addrs {
			if p, err := netip.ParsePrefix(a); err == nil {
				own = append(own, p.Masked())
			}
		}
		for _, n := range s.Networks {
			v.Reach[n] = "routed"
			if p, err := parsePrefix(n); err == nil {
				for _, o := range own {
					if o.Overlaps(p) {
						v.Reach[n] = "own"
						break
					}
				}
			}
		}
	}
	return v
}

func (r *Registry) uniqueNameLocked(name, self string) string {
	taken := func(n string) bool {
		return slices.ContainsFunc(r.f.Scanners, func(s *Scanner) bool { return s.ID != self && strings.EqualFold(s.Name, n) })
	}
	if !taken(name) {
		return name
	}
	for i := 2; ; i++ {
		if n := fmt.Sprintf("%s-%d", name, i); !taken(n) {
			return n
		}
	}
}

// cleanName keeps a name short and printable.
func cleanName(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s))
	if utf8.RuneCountInString(s) > 64 {
		s = string([]rune(s)[:64])
	}
	return s
}

func randomID() string {
	return strings.ToLower(strings.NewReplacer("-", "a", "_", "b").Replace(randomSecret(9)))
}

func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid network %q", s)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid network %q", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}
