// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package credscan

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
	"github.com/jrsamsanchez/vigil/internal/vulndb"
)

// MaxHosts is how many hosts Run signs in to at once.
const MaxHosts = 8

// collectFn is collect; tests may replace it.
var collectFn = collect

type hostPorts struct {
	host, ip string
	open     map[int]bool
}

// applies says whether login c is worth trying on h: an SSH login when
// its port is open; a WinRM login when 5985 or 5986 (or its own port) is
// open. Only HTTPS is used, so a host with only 5985 open fails with a
// warning that says so.
func (h hostPorts) applies(c Credential) bool {
	switch c.Kind {
	case KindSSH:
		return h.open[c.Port]
	case KindWinRM:
		return h.open[c.Port] || h.open[5985] || h.open[5986]
	}
	return false
}

// Run is the credentialed step of a scan. For each host in services with
// a port open that one of the logins ids signs in on (SSH: its port,
// usually 22; WinRM: 5985 or 5986), it tries those logins in order; the
// first that signs in wins. It reads the host's inventory, calls want
// (so the database can fetch that system's advisories; may be nil), asks q
// which CVEs apply, and makes findings. Hosts that cannot be signed in to
// produce a warning naming the host and the login, never the secret. At
// most MaxHosts hosts are scanned at once.
func Run(ctx context.Context, q vulndb.Querier, want func(*model.Inventory), vault Logins, ids []string,
	services []model.Service, log *slog.Logger) (invs []*model.Inventory, findings []model.Finding, warnings []string) {
	if log == nil {
		log = slog.Default()
	}
	if vault == nil || len(ids) == 0 {
		return nil, nil, nil
	}
	var logins []Credential
	for _, id := range slices.Compact(slices.Clone(ids)) {
		c, err := vault.Get(id)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("login %s cannot be used: %v", id, err))
			continue
		}
		logins = append(logins, c)
	}
	if len(logins) == 0 {
		return nil, nil, warnings
	}

	byIP := map[string]*hostPorts{}
	var order []string
	for _, s := range services {
		if net.ParseIP(s.IP) == nil || (s.Protocol != "" && s.Protocol != "tcp") {
			continue
		}
		h := byIP[s.IP]
		if h == nil {
			h = &hostPorts{host: or(s.Host, s.IP), ip: s.IP, open: map[int]bool{}}
			byIP[s.IP] = h
			order = append(order, s.IP)
		}
		h.open[s.Port] = true
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, MaxHosts)
	for _, ip := range order {
		h := byIP[ip]
		var try []Credential
		for _, c := range logins {
			if h.applies(c) {
				try = append(try, c)
			}
		}
		if len(try) == 0 {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			inv, fs, warns := scanHost(ctx, q, want, vault.HostKeys(), h, try, log)
			mu.Lock()
			defer mu.Unlock()
			if inv != nil {
				invs = append(invs, inv)
			}
			findings = append(findings, fs...)
			warnings = append(warnings, warns...)
		}()
	}
	wg.Wait()
	sort.Slice(invs, func(i, j int) bool { return invs[i].IP < invs[j].IP })
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
	sort.Strings(warnings)
	return invs, findings, warnings
}

func scanHost(ctx context.Context, q vulndb.Querier, want func(*model.Inventory), hk *HostKeys, h *hostPorts,
	try []Credential, log *slog.Logger) (*model.Inventory, []model.Finding, []string) {
	var warns []string
	for _, c := range try {
		port := c.Port
		if c.Kind == KindWinRM && !h.open[port] && h.open[5986] {
			port = 5986
		}
		start := time.Now()
		inv, err := collectFn(ctx, h.host, h.ip, port, c, hk)
		if err != nil {
			log.Info("credentialed scan: sign-in or inventory failed", "host", h.host, "ip", h.ip, "port", port, "login", c, "err", err)
			warns = append(warns, fmt.Sprintf("%s (%s): login %q (%s as %s) did not work: %v", h.host, h.ip, c.Name, c.Kind, c.Username, err))
			continue
		}
		log.Info("credentialed scan: inventory read", "host", h.host, "ip", h.ip, "login", c, "os", inv.OS,
			"distro", inv.DistroID, "version", inv.VersionID, "packages", len(inv.Packages), "kbs", len(inv.KBs),
			"took", time.Since(start).Round(time.Millisecond))
		if want != nil {
			want(inv)
		}
		if q == nil {
			return inv, nil, nil
		}
		vulns, err := Match(ctx, q, inv)
		if err != nil {
			return inv, nil, []string{fmt.Sprintf("%s (%s): the installed packages were read but could not be matched to advisories: %v", h.host, h.ip, err)}
		}
		// Warnings from logins tried before are moot: one worked.
		return inv, Findings(inv, vulns, time.Now()), nil
	}
	return nil, nil, warns
}
