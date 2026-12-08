// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package scope enforces the authorized-target allowlist. Every scan target
// must fall inside the allowlist before any packet is sent; the scanner never
// trusts the operator to self-police.
package scope

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// MaxHostsPerTarget caps CIDR expansion so a typo can't launch a /8 scan.
const MaxHostsPerTarget = 65536

// Allowlist is the set of networks and domains an operator is authorized to scan.
type Allowlist struct {
	Networks []netip.Prefix
	Domains  []string // "example.com" matches itself; "*.example.com" matches subdomains
}

type fileFormat struct {
	Networks []string `yaml:"networks"`
	Domains  []string `yaml:"domains"`
}

// Load reads a YAML allowlist file:
//
//	networks: [10.0.0.0/24, 192.168.1.10]
//	domains:  [example.com, "*.example.com"]
func Load(path string) (*Allowlist, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// Unknown keys are refused: a misspelled key such as "exclude:" or
	// "netwroks:" must not be silently ignored.
	var f fileFormat
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("scope file %s: %w (it may hold only networks: and domains:)", path, err)
	}
	return New(f.Networks, f.Domains)
}

// New builds an allowlist from CIDR/IP strings and domain patterns.
func New(networks, domains []string) (*Allowlist, error) {
	a := &Allowlist{}
	for _, n := range networks {
		p, err := parsePrefix(n)
		if err != nil {
			return nil, err
		}
		a.Networks = append(a.Networks, p)
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d == "" || d == "*" || d == "*." {
			return nil, fmt.Errorf("invalid domain pattern %q", d)
		}
		a.Domains = append(a.Domains, d)
	}
	if len(a.Networks) == 0 && len(a.Domains) == 0 {
		return nil, errors.New("scope allowlist is empty: declare the networks and domains you are authorized to scan")
	}
	if len(a.Networks) == 0 {
		// A name can resolve anywhere (loopback, a cloud metadata address, a
		// CDN someone else owns), so names are only scanned at addresses the
		// scope lists as well.
		return nil, errors.New("list the networks or addresses your domains resolve to as well: a host name is only scanned at addresses inside the scope's networks")
	}
	return a, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid network %q: %w", s, err)
		}
		return p.Masked(), nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid address %q: %w", s, err)
	}
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

// AllowsIP reports whether ip is inside an allowed network.
func (a *Allowlist) AllowsIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range a.Networks {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// AllowsDomain reports whether a hostname matches an allowed domain pattern.
func (a *Allowlist) AllowsDomain(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range a.Domains {
		if strings.HasPrefix(d, "*.") {
			if strings.HasSuffix(host, d[1:]) && len(host) > len(d)-1 {
				return true
			}
		} else if host == d {
			return true
		}
	}
	return false
}

// Target is a single resolved address to scan, with the name it came from.
type Target struct {
	Addr netip.Addr
	Name string // hostname if the operator gave one
}

func (t Target) String() string {
	if t.Name != "" {
		return t.Name + " (" + t.Addr.String() + ")"
	}
	return t.Addr.String()
}

// Resolver lets tests replace DNS.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Expand turns operator-supplied targets (IPs, CIDRs, hostnames) into
// addresses, refusing anything outside the allowlist. Host names must match
// an allowed domain AND every address they resolve to must be inside an
// allowed network. Names are resolved once here and only these addresses
// are scanned, so a later DNS answer cannot move the scan.
func (a *Allowlist) Expand(ctx context.Context, r Resolver, targets []string) ([]Target, error) {
	if r == nil {
		r = net.DefaultResolver
	}
	var out []Target
	seen := map[netip.Addr]bool{}
	add := func(t Target) {
		if !seen[t.Addr] {
			seen[t.Addr] = true
			out = append(out, t)
		}
	}
	for _, raw := range targets {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		// IP or CIDR
		if p, err := parsePrefix(raw); err == nil {
			if free := p.Addr().BitLen() - p.Bits(); free > 16 || 1<<free > MaxHostsPerTarget {
				return nil, fmt.Errorf("target %s is larger than /%d; split it up", raw, p.Addr().BitLen()-16)
			}
			for ip := p.Addr(); p.Contains(ip); ip = ip.Next() {
				if !a.AllowsIP(ip) {
					return nil, fmt.Errorf("target %s is outside the scope allowlist", ip)
				}
				add(Target{Addr: ip})
				if !ip.Next().IsValid() {
					break
				}
			}
			continue
		}
		// Hostname
		if !a.AllowsDomain(raw) {
			return nil, fmt.Errorf("target %s is outside the scope allowlist", raw)
		}
		ips, err := r.LookupNetIP(ctx, "ip", raw)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", raw, err)
		}
		for _, ip := range ips {
			ip = ip.Unmap()
			if !a.AllowsIP(ip) {
				return nil, fmt.Errorf("target %s resolves to %s, which is outside the scope allowlist", raw, ip)
			}
			add(Target{Addr: ip, Name: raw})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no targets given")
	}
	return out, nil
}
