// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Command vigil is an open source vulnerability scanner and manager.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jrsamsanchez/vigil/internal/discovery"
	"github.com/jrsamsanchez/vigil/internal/fleet"
	"github.com/jrsamsanchez/vigil/internal/intel"
	"github.com/jrsamsanchez/vigil/internal/report"
	"github.com/jrsamsanchez/vigil/internal/scan"
	"github.com/jrsamsanchez/vigil/internal/scope"
	"github.com/jrsamsanchez/vigil/internal/signalith"
)

// exitRemoved is the exit status of a scanner its server removed; the
// systemd unit doesn't restart it.
const exitRemoved = 3

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `Vigil finds and ranks vulnerabilities on networks you are authorized to scan.

Usage:
  vigil serve [--data FOLDER] [--listen :8443]
  vigil initial-password [--data FOLDER]
  vigil scan --scope scope.yaml [options] TARGET...
  vigil checks [--checks FOLDER] [--fingerprints FOLDER]
  vigil join [--service] TOKEN
  vigil scanner [--data FOLDER]
  vigil version

TARGET is an address (192.0.2.10), a network up to a /16 (192.0.2.0/24),
or a host name. Every target must be inside the scope file's networks or
domains; Vigil refuses to scan anything else.

"vigil serve" starts the web interface. Run "vigil serve -h" or
"vigil scan -h" for their options. "vigil checks" lists every check and
counts the fingerprints, including those in folders you add.

"vigil join" and "vigil scanner" make this computer a scanner for a Vigil
server, to scan a network zone from inside it or to add scanning capacity.
Get the line to run from the server's Scanners page.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "scan":
		err = runScan(ctx, os.Args[2:], os.Stdout, os.Stderr)
	case "serve":
		err = runServe(ctx, os.Args[2:], os.Stderr)
	case "checks":
		err = runChecks(os.Args[2:], os.Stdout)
	case "join":
		err = runJoin(ctx, os.Args[2:], os.Stdin, os.Stdout, os.Stderr)
	case "scanner":
		err = runScanner(ctx, os.Args[2:], os.Stderr)
	case "initial-password":
		err = runInitialPassword(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("vigil", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "vigil: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vigil:", err)
		if fleet.IsRemoved(err) {
			// The service manager must not restart a removed scanner.
			os.Exit(exitRemoved)
		}
		os.Exit(1)
	}
}

func runScan(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopeFile := fs.String("scope", "", "YAML file listing the networks and domains you are authorized to scan (required)")
	ports := fs.String("ports", "top", `ports to scan: "top" (Vigil's common ports) or a list such as 22,80,443,8000-8100`)
	skipList := fs.String("skip", "", "comma-separated addresses or networks never to scan")
	ratePS := fs.Float64("rate", 500, "most new connections per second")
	gentle := fs.Bool("gentle", false, "scan slowly (one probe at a time, 20 per second) for fragile devices")
	passive := fs.Bool("passive", false, "skip checks that send requests beyond port discovery")
	noCVE := fs.Bool("no-cve", false, "do not look CVEs up in the National Vulnerability Database")
	nvdURL := fs.String("nvd-url", envOr("VIGIL_NVD_URL", ""), "CVE API 2.0 address (default: the NVD's)")
	kevURL := fs.String("kev-url", envOr("VIGIL_KEV_URL", ""), `CISA KEV catalog address, or "off"`)
	epssURL := fs.String("epss-url", envOr("VIGIL_EPSS_URL", ""), `EPSS API address, or "off"`)
	cacheDir := fs.String("cache", envOr("VIGIL_CACHE", ""), "folder for cached lookups (default: the user cache folder)")
	format := fs.String("format", "text", "output format: text or json")
	outFile := fs.String("o", "", "write the results to this file instead of the screen")
	sigURL := fs.String("signalith", envOr("VIGIL_SIGNALITH_URL", ""), "send the results to this Signalith server's HEC intake (https://host:port)")
	network := fs.String("network", "", "name for the scanned network, shown in Signalith as scan_network")
	verbose := fs.Bool("verbose", false, "log progress")
	udp := fs.String("udp", "default", `UDP services to ask: "default" (DNS, NTP, NetBIOS, SNMP, IPMI, SSDP, SIP, memcached), "off", or a list of those ports`)
	snmp := fs.String("snmp-community", "", "comma-separated SNMP communities to try (none by default; trying \"public\" is a login attempt, so only list it if you may)")
	extra := addExtensionFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *scopeFile == "" {
		return errors.New("--scope is required: list the networks and domains you are authorized to scan in a YAML file")
	}
	allow, err := scope.Load(*scopeFile)
	if err != nil {
		return err
	}
	portList, err := discovery.ParsePorts(*ports)
	if err != nil {
		return err
	}
	udpList, err := discovery.ParseUDPPorts(*udp)
	if err != nil {
		return err
	}
	if err := extra.load(stderr); err != nil {
		return err
	}
	dopt := discovery.DefaultOptions()
	dopt.Ports = portList
	dopt.UDPPorts = udpList
	if *snmp != "" {
		for _, c := range strings.Split(*snmp, ",") {
			if c = strings.TrimSpace(c); c != "" {
				dopt.SNMPCommunities = append(dopt.SNMPCommunities, c)
			}
		}
	}
	dopt.RatePerSecond = *ratePS
	if *gentle {
		dopt.Concurrency, dopt.RatePerSecond = 1, 20
	}
	level := slog.LevelWarn
	if *verbose {
		level = slog.LevelInfo
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))

	cache, err := intel.NewCache(*cacheDir)
	if err != nil {
		return fmt.Errorf("cache folder: %w", err)
	}
	opt := scan.Options{
		Targets: fs.Args(), Scope: allow, Discovery: dopt, PassiveOnly: *passive,
		Cache: cache, KEVURL: *kevURL, EPSSURL: *epssURL, Log: log,
	}
	if *skipList != "" {
		opt.Skip = strings.Split(*skipList, ",")
	}
	if !*noCVE {
		opt.NVD = intel.NewNVD(*nvdURL, os.Getenv("VIGIL_NVD_API_KEY"))
	}
	if *verbose {
		last := time.Now()
		opt.Progress = func(done, total int) {
			if time.Since(last) > 2*time.Second || done == total {
				last = time.Now()
				log.Info("discovery", "probes", done, "of", total)
			}
		}
	}
	res, err := scan.Run(ctx, opt)
	if err != nil {
		return err
	}

	w := stdout
	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	switch *format {
	case "json":
		err = report.JSON(w, res)
	case "text":
		err = report.Text(w, res)
	default:
		return fmt.Errorf("unknown format %q: use text or json", *format)
	}
	if err != nil {
		return err
	}

	if *sigURL != "" {
		token := os.Getenv("VIGIL_SIGNALITH_TOKEN")
		if token == "" {
			return errors.New("set VIGIL_SIGNALITH_TOKEN to a Signalith agent token with HEC allowed")
		}
		host, _ := os.Hostname()
		id := strconv.FormatInt(res.StartedAt.UnixNano(), 36)
		events := signalith.Events(res, host, id, *network)
		s := &signalith.Sender{URL: *sigURL, Token: token}
		if err := s.Send(ctx, events); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "Sent %d events to Signalith.\n", len(events))
	}
	return nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
