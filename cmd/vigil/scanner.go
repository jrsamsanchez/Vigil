// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/jrsamsanchez/vigil/internal/credscan"
	"github.com/jrsamsanchez/vigil/internal/fleet"
	"github.com/jrsamsanchez/vigil/internal/model"
)

// defaultScannerDir is where a scanner keeps its files when it is not a
// service: the user's config folder, next to (not inside) the server's
// data, so one computer can run both.
func defaultScannerDir() string {
	if d := os.Getenv("VIGIL_SCANNER_DATA"); d != "" {
		return d
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "vigil-scanner"
	}
	return filepath.Join(base, "vigil-scanner")
}

func runJoin(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", "", "folder for the scanner's key and files (default: "+defaultScannerDir()+", or "+serviceDataDir()+" with --service)")
	name := fs.String("name", "", "name shown on the server's Scanners page (default: this computer's name)")
	service := fs.Bool("service", false, "also install and start the scanner as a service ("+serviceKind()+"); needs administrator rights")
	jobs := fs.Int("jobs", 1, "scan parts to run at once")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: vigil join [--service] [--name NAME] [--data FOLDER] TOKEN

Joins this computer to a Vigil server as a scanner. Make the line with
the token on the server's Scanners page (Add a scanner). Give the token
as "-" to read it from standard input, so it does not show in the list
of running programs, or in VIGIL_JOIN.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	raw := os.Getenv("VIGIL_JOIN")
	switch {
	case fs.NArg() > 1:
		return errors.New("give one join token")
	case fs.NArg() == 1 && fs.Arg(0) == "-":
		line, err := bufio.NewReader(io.LimitReader(stdin, 64<<10)).ReadString('\n')
		if err != nil && line == "" {
			return errors.New("no join token on standard input")
		}
		raw = line
	case fs.NArg() == 1:
		raw = fs.Arg(0)
	}
	if strings.TrimSpace(raw) == "" {
		fs.Usage()
		return errors.New("give the join token from the server's Scanners page")
	}
	tok, err := fleet.ParseToken(raw)
	if err != nil {
		return err
	}
	if *jobs < 1 || *jobs > 16 {
		return errors.New("--jobs is 1 to 16")
	}
	dir := *data
	if dir == "" {
		dir = defaultScannerDir()
		if *service {
			dir = serviceDataDir()
		}
	}
	if *service {
		// Checked before joining, so a join token isn't spent on a
		// computer that can't install the service.
		if err := servicePreflight(); err != nil {
			return err
		}
		if err := prepareServiceDir(dir); err != nil {
			return err
		}
	}
	cfg, err := fleet.Join(ctx, tok, *name, dir, fleet.ThisHello(version, *jobs))
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Joined %s as scanner %q. Its key is in %s.\n", cfg.Server, cfg.Name, filepath.Join(dir, fleet.ConfigFile))
	if !*service {
		fmt.Fprintf(stdout, "\nStart it with:\n\n    vigil scanner --data %s\n\n", quoteArg(dir))
		return nil
	}
	if err := installService(dir, *jobs, stdout); err != nil {
		return fmt.Errorf("joined, but the service could not be installed: %w", err)
	}
	fmt.Fprintf(stdout, "The scanner runs as a service and starts with the computer. It shows as ready on the server's Scanners page within a minute.\n")
	return nil
}

func quoteArg(s string) string {
	if strings.ContainsAny(s, " \t'\"") {
		return `"` + s + `"`
	}
	return s
}

func runScanner(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("scanner", flag.ContinueOnError)
	fs.SetOutput(stderr)
	data := fs.String("data", defaultScannerDir(), "the scanner's folder, as given to vigil join")
	jobs := fs.Int("jobs", 1, "scan parts to run at once (1 to 16)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *jobs < 1 || *jobs > 16 {
		return errors.New("--jobs is 1 to 16")
	}
	run := func(ctx context.Context, logOut io.Writer) error {
		log := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: slog.LevelInfo}))
		cfg, err := fleet.LoadConfig(*data)
		if err != nil {
			return err
		}
		hosts := credscan.NewHostKeys(filepath.Join(*data, "known_hosts"))
		a := &fleet.Agent{Config: cfg, Version: version, Slots: *jobs, Log: log,
			Run: func(ctx context.Context, job fleet.Job, progress func(done, total int)) (*model.ScanResult, error) {
				var logins credscan.Logins
				if len(job.Credentials) > 0 {
					jl, err := credscan.OpenJobLogins(job.Logins, hosts)
					if err != nil {
						return nil, err
					}
					logins = jl
				}
				return collectJob(ctx, job, logins, progress, log, nil)
			}}
		return a.Loop(ctx)
	}
	if handled, err := runAsService(*data, run); handled {
		return err
	}
	return run(ctx, stderr)
}
