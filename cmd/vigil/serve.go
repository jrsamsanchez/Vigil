// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jrsamsanchez/vigil/internal/credscan"
	"github.com/jrsamsanchez/vigil/internal/discovery"
	"github.com/jrsamsanchez/vigil/internal/fleet"
	"github.com/jrsamsanchez/vigil/internal/intel"
	"github.com/jrsamsanchez/vigil/internal/model"
	"github.com/jrsamsanchez/vigil/internal/risk"
	"github.com/jrsamsanchez/vigil/internal/scan"
	"github.com/jrsamsanchez/vigil/internal/scope"
	"github.com/jrsamsanchez/vigil/internal/server"
	"github.com/jrsamsanchez/vigil/internal/store"
	"github.com/jrsamsanchez/vigil/internal/vulndb"
)

// defaultDataDir is the per-user config folder (for example
// ~/.config/vigil or %AppData%\vigil), or VIGIL_DATA.
func defaultDataDir() string {
	if d := os.Getenv("VIGIL_DATA"); d != "" {
		return d
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "vigil-data"
	}
	return filepath.Join(base, "vigil")
}

func runServe(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", defaultDataDir(), "folder that holds Vigil's data, certificate and password")
	listen := fs.String("listen", envOr("VIGIL_LISTEN", "127.0.0.1:8443"), "address to serve HTTPS on; use :8443 to allow other computers")
	certFile := fs.String("cert", "", "TLS certificate file of your own (default: one Vigil makes)")
	keyFile := fs.String("key", "", "its private key file")
	noCVE := fs.Bool("no-cve", false, "do not look CVEs up")
	ext := addExtensionFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := ext.load(stderr); err != nil {
		return err
	}

	st, err := store.Open(*data)
	if err != nil {
		return fmt.Errorf("data folder %s: %w", *data, err)
	}
	auth, initial, err := server.LoadAuth(*data)
	if err != nil {
		return err
	}
	cert, err := server.LoadOrCreateCert(*data, *certFile, *keyFile)
	if err != nil {
		return fmt.Errorf("TLS certificate: %w", err)
	}
	cache, err := intel.NewCache(filepath.Join(*data, "cache"))
	if err != nil {
		return err
	}
	in := server.Intel{Cache: cache, KEVURL: os.Getenv("VIGIL_KEV_URL"), EPSSURL: os.Getenv("VIGIL_EPSS_URL"),
		HTTP: &http.Client{Timeout: 2 * time.Minute}}
	if !*noCVE {
		in.NVD = intel.NewNVD(os.Getenv("VIGIL_NVD_URL"), os.Getenv("VIGIL_NVD_API_KEY"))
	}
	db, err := vulndb.Open(*data, vulndb.Config{
		NVD: os.Getenv("VIGIL_NVD_URL"), NVDAPIKey: os.Getenv("VIGIL_NVD_API_KEY"),
		KEV: os.Getenv("VIGIL_KEV_URL"), EPSS: os.Getenv("VIGIL_EPSS_URL"),
		OSV: os.Getenv("VIGIL_OSV_URL"), MSRC: os.Getenv("VIGIL_MSRC_URL"), Log: log,
	})
	if err != nil {
		return fmt.Errorf("vulnerability database: %w", err)
	}
	if !*noCVE {
		go db.Run(ctx)
	}
	vault, err := credscan.OpenVault(*data)
	if err != nil {
		return fmt.Errorf("logins: %w", err)
	}

	runner := &server.Runner{Store: st, Intel: in, Log: log}
	if !*noCVE {
		runner.Local = db
	}
	anOpts := scan.Options{Cache: cache, KEVURL: in.KEVURL, EPSSURL: in.EPSSURL, HTTP: in.HTTP, Log: log}
	runner.Collect = func(ctx context.Context, job fleet.Job, progress func(done, total int)) (*model.ScanResult, error) {
		return collectJob(ctx, job, vault, progress, log, nil)
	}
	runner.Credentialed = func(ctx context.Context, res *model.ScanResult) []string {
		o := anOpts
		o.Local = runner.Local
		return credentialed(ctx, db, res, o, log)
	}
	runner.Logins = func(ids []string) (json.RawMessage, error) { return credscan.SealForScanner(vault, ids) }

	reg, err := fleet.OpenRegistry(*data)
	if err != nil {
		return fmt.Errorf("scanners: %w", err)
	}
	pin, err := fleet.Pin(cert)
	if err != nil {
		return fmt.Errorf("TLS certificate: %w", err)
	}
	hub := &fleet.Hub{Reg: reg, Work: runner, Pin: pin, Version: version, Loopback: loopbackListen(*listen), User: server.User, Log: log,
		InScope: func(p netip.Prefix) bool {
			sc := st.Scope()
			a, err := scope.New(sc.Networks, sc.Domains)
			if err != nil {
				return false
			}
			for _, n := range a.Networks {
				if n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
					return true
				}
			}
			return false
		}}
	runner.Fleet, runner.Wake = reg, hub.Wake
	runner.Start(ctx)
	go hub.Watch(ctx)

	inUse := func(id string) bool {
		for _, sc := range st.Scans() {
			if (sc.Status == store.ScanQueued || sc.Status == store.ScanRunning) && slices.Contains(sc.Request.Credentials, id) {
				return true
			}
		}
		return false
	}
	extra := vault.Routes(inUse)
	maps.Copy(extra, hub.AdminRoutes())
	extra["GET /api/vulndb"] = func(w http.ResponseWriter, r *http.Request) { server.WriteJSON(w, db.Status()) }
	extra["POST /api/vulndb/sync"] = func(w http.ResponseWriter, r *http.Request) {
		go func() {
			if err := db.Sync(context.WithoutCancel(ctx)); err != nil {
				log.Warn("vulnerability database sync", "err", err)
			}
		}()
		server.WriteJSON(w, map[string]any{"started": true})
	}
	srv := &server.Server{Store: st, Auth: auth, Runner: runner, Log: log, Extra: extra, Public: hub.ScannerRoutes(), Info: func() map[string]any {
		scanners, _ := reg.List()
		online := 0
		for _, s := range scanners {
			if s.State != "offline" {
				online++
			}
		}
		return map[string]any{"version": version, "cve_lookups": !*noCVE, "nvd_api_key": os.Getenv("VIGIL_NVD_API_KEY") != "",
			"credentialed_scans": true, "scanners": len(scanners), "scanners_online": online, "this_server_scans": reg.Settings().ScansLocally()}
	}}

	host := *listen
	if strings.HasPrefix(host, ":") || strings.HasPrefix(host, "0.0.0.0:") {
		h, _ := os.Hostname()
		host = h + host[strings.Index(host, ":"):]
	}
	log.Info("Vigil is running", "url", "https://"+host, "data", *data)
	if initial != "" {
		fmt.Fprintf(stderr, "\nFirst start: sign in as %s with this password, then choose your own:\n\n    %s\n\nIt is also in %s until you change it.\n\n",
			server.AdminUser, initial, filepath.Join(*data, "initial-password"))
	}
	return srv.ListenAndServe(ctx, *listen, cert)
}

func runInitialPassword(args []string) error {
	fs := flag.NewFlagSet("initial-password", flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "Vigil's data folder")
	if err := fs.Parse(args); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(*data, "initial-password"))
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("there is no initial password: it was changed already, or Vigil has not started yet with this data folder")
	}
	if err != nil {
		return err
	}
	fmt.Printf("user: %s\npassword: %s", server.AdminUser, b)
	return nil
}

// credentialed matches the inventories a scan read (on this server or on
// scanners) to advisories: package findings are added, and version-only
// network findings on hosts whose packages were matched are settled by
// that data.
func credentialed(ctx context.Context, db *vulndb.DB, res *model.ScanResult, o scan.Options, log *slog.Logger) []string {
	var warnings []string
	var pkgFindings []model.Finding
	network := res.Findings
	now := time.Now().UTC()
	for _, inv := range res.Inventories {
		if err := db.Ensure(ctx, inv); err != nil && !errors.Is(err, vulndb.ErrNotCovered) {
			log.Warn("advisories for host", "host", inv.IP, "err", err)
		}
		vulns, err := credscan.Match(ctx, db, inv)
		if err != nil {
			if errors.Is(err, vulndb.ErrNotCovered) {
				warnings = append(warnings, fmt.Sprintf("%s: signed in, but no advisory source covers %s yet, so its packages were not checked", inv.IP, osName(inv)))
			} else {
				warnings = append(warnings, fmt.Sprintf("%s (%s): the installed packages were read but could not be matched to advisories: %v", inv.Host, inv.IP, err))
			}
			continue
		}
		pkgFindings = append(pkgFindings, credscan.Findings(inv, vulns, now)...)
		network = credscan.Settle(network, inv, vulns)
		res.Settled = append(res.Settled, inv.IP)
	}
	res.Findings = append(network, pkgFindings...)
	warnings = append(warnings, scan.Enrich(ctx, log, o.HTTP, o, res.Findings)...)
	risk.Rank(res.Findings)
	return warnings
}

// collectJob runs one part of a scan: ports, software and safe checks,
// then, with logins, the hosts' installed packages. It is what this
// server and every scanner run; matching to vulnerabilities is left to
// the server.
func collectJob(ctx context.Context, job fleet.Job, logins credscan.Logins, progress func(done, total int), log *slog.Logger,
	tune func(*discovery.Options)) (*model.ScanResult, error) {
	o, err := server.JobOptions(job, tune)
	if err != nil {
		return nil, err
	}
	o.Log, o.Progress = log, progress
	res, err := scan.Collect(ctx, o)
	if err != nil {
		return nil, err
	}
	if len(job.Credentials) > 0 {
		if logins == nil {
			res.Warnings = append(res.Warnings, "Credentialed scans are not available here.")
		} else {
			invs, _, warns := credscan.Run(ctx, nil, nil, logins, job.Credentials, res.Services, log)
			res.Inventories = invs
			res.Warnings = append(res.Warnings, warns...)
		}
	}
	return res, ctx.Err()
}

// loopbackListen reports whether an address to listen on is this
// computer only, which scanners can't reach.
func loopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func osName(inv *model.Inventory) string {
	switch {
	case inv.PrettyName != "":
		return inv.PrettyName
	case inv.WindowsProduct != "":
		return inv.WindowsProduct + " " + inv.WindowsBuild
	}
	return strings.TrimSpace(inv.DistroID + " " + inv.VersionID)
}
