// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jrsamsanchez/vigil/internal/intel"
	"github.com/jrsamsanchez/vigil/internal/server"
	"github.com/jrsamsanchez/vigil/internal/store"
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
	if err := fs.Parse(args); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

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
	runner := &server.Runner{Store: st, Intel: in, Log: log}
	runner.Start(ctx)
	srv := &server.Server{Store: st, Auth: auth, Runner: runner, Log: log, Info: func() map[string]any {
		return map[string]any{"version": version, "cve_lookups": in.NVD != nil, "nvd_api_key": in.NVD != nil && in.NVD.HasKey()}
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
