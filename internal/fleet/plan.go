// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/jrsamsanchez/vigil/internal/scope"
)

// Auto is the choice of worker that lets Vigil decide: each scanner its
// zone, the rest shared out.
const Auto = ""

// PartPlan is one part of a scan before it runs.
type PartPlan struct {
	Targets []string
	// Workers may run the part: scanner IDs, or Local for the server.
	Workers []string
}

// chunkSize is roughly how many addresses go in a part when a group of
// addresses is shared by several workers.
const chunkSize = 64

// Plan splits a scan's targets into parts.
//
// choice picks one worker for the whole scan (Local or a scanner ID), or
// is Auto. With Auto, an address inside one or more scanners' networks
// goes to the scanners with the most specific of those networks; any other
// address is shared by the scanners without networks and, when local is
// true, the server. A host name goes where its first address would.
//
// With no scanner at all, the plan is one part with the targets as given,
// run by the server: the same scan as a server without scanners runs.
func Plan(ctx context.Context, allow *scope.Allowlist, r scope.Resolver, targets []string, choice string, workers []Worker, local bool) ([]PartPlan, error) {
	if choice != Auto {
		if choice != Local && !slices.ContainsFunc(workers, func(w Worker) bool { return w.ID == choice }) {
			return nil, errors.New("that scanner was removed: pick another one")
		}
		return []PartPlan{{Targets: slices.Clone(targets), Workers: []string{choice}}}, nil
	}
	var pool []string
	zoned := false
	for _, w := range workers {
		if len(w.Networks) == 0 {
			pool = append(pool, w.ID)
		} else {
			zoned = true
		}
	}
	if local {
		pool = append(pool, Local)
	}
	if !zoned && len(pool) == 1 {
		return []PartPlan{{Targets: slices.Clone(targets), Workers: pool}}, nil
	}

	// route names the workers for one address.
	route := func(a netip.Addr) []string {
		best := -1
		var ids []string
		for _, w := range workers {
			for _, p := range w.Networks {
				if !p.Contains(a) || p.Bits() < best {
					continue
				}
				if p.Bits() > best {
					best, ids = p.Bits(), nil
				}
				if !slices.Contains(ids, w.ID) {
					ids = append(ids, w.ID)
				}
			}
		}
		if ids != nil {
			return ids
		}
		return pool
	}
	type group struct {
		workers []string
		addrs   []netip.Addr
		names   []string
	}
	groups := map[string]*group{}
	var order []string
	get := func(ws []string) *group {
		if len(ws) == 0 {
			return nil
		}
		ws = slices.Clone(ws)
		sort.Strings(ws)
		key := strings.Join(ws, ",")
		g := groups[key]
		if g == nil {
			g = &group{workers: ws}
			groups[key] = g
			order = append(order, key)
		}
		return g
	}
	noWorker := func(what string) error {
		return fmt.Errorf("%s is outside every scanner's networks, and this server doesn't scan: give a scanner without networks room for it, or turn this server's scanning on (Scanners page)", what)
	}
	for _, raw := range targets {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, err := parsePrefix(raw); err == nil {
			ts, err := allow.Expand(ctx, r, []string{raw})
			if err != nil {
				return nil, err
			}
			for _, t := range ts {
				g := get(route(t.Addr))
				if g == nil {
					return nil, noWorker(t.Addr.String())
				}
				g.addrs = append(g.addrs, t.Addr)
			}
			continue
		}
		// A host name: route it by its first address, but keep the name,
		// so the worker resolves it again (inside a zone, its own DNS may
		// answer differently) and the results show it.
		ts, err := allow.Expand(ctx, r, []string{raw})
		if err != nil {
			return nil, err
		}
		ws := pool
		if len(ts) > 0 {
			ws = route(ts[0].Addr)
		}
		g := get(ws)
		if g == nil {
			return nil, noWorker(raw)
		}
		g.names = append(g.names, raw)
	}

	var out []PartPlan
	for _, key := range order {
		g := groups[key]
		slices.SortFunc(g.addrs, func(a, b netip.Addr) int { return a.Compare(b) })
		g.addrs = slices.Compact(g.addrs)
		n := 1
		if len(g.workers) > 1 {
			n = min(max((len(g.addrs)+chunkSize-1)/chunkSize, 1), 2*len(g.workers))
		}
		parts := make([]PartPlan, n)
		for i := range parts {
			lo, hi := i*len(g.addrs)/n, (i+1)*len(g.addrs)/n
			parts[i] = PartPlan{Targets: Compress(g.addrs[lo:hi]), Workers: g.workers}
		}
		for i, name := range g.names {
			parts[i%n].Targets = append(parts[i%n].Targets, name)
		}
		for _, p := range parts {
			if len(p.Targets) > 0 {
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("list at least one address, network or host name to scan")
	}
	return out, nil
}

// Compress writes sorted, unique addresses as the fewest networks and
// single addresses that cover exactly them.
func Compress(addrs []netip.Addr) []string {
	var out []string
	for i := 0; i < len(addrs); {
		// The run of consecutive addresses from i.
		j := i
		for j+1 < len(addrs) && addrs[j].Next() == addrs[j+1] {
			j++
		}
		lo, hi := addrs[i], addrs[j]
		for {
			bits := lo.BitLen()
			for b := lo.BitLen() - 1; b >= 0 && lo.BitLen()-b <= 16; b-- {
				p := netip.PrefixFrom(lo, b).Masked()
				if p.Addr() != lo || lastAddr(p).Compare(hi) > 0 {
					break
				}
				bits = b
			}
			p := netip.PrefixFrom(lo, bits)
			if bits == lo.BitLen() {
				out = append(out, lo.String())
			} else {
				out = append(out, p.String())
			}
			last := lastAddr(p)
			if last.Compare(hi) >= 0 || !last.Next().IsValid() {
				break
			}
			lo = last.Next()
		}
		i = j + 1
	}
	return out
}

// lastAddr is the highest address in p.
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	if a.Is4() {
		b := a.As4()
		for i := p.Bits(); i < 32; i++ {
			b[i/8] |= 1 << (7 - i%8)
		}
		return netip.AddrFrom4(b)
	}
	b := a.As16()
	for i := p.Bits(); i < 128; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom16(b)
}
