// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/jrsamsanchez/vigil/internal/checks"
	"github.com/jrsamsanchez/vigil/internal/fingerprint"
)

// extensions are the folders of fingerprints and checks an operator adds.
type extensions struct {
	fingerprints, checks *string
}

func addExtensionFlags(fs *flag.FlagSet) extensions {
	return extensions{
		fingerprints: fs.String("fingerprints", envOr("VIGIL_FINGERPRINTS", ""), "folder of extra fingerprint rules (YAML; see docs/fingerprints.md)"),
		checks:       fs.String("checks", envOr("VIGIL_CHECKS", ""), "folder of extra checks (YAML; see docs/checks.md)"),
	}
}

func (e extensions) load(log io.Writer) error {
	if *e.fingerprints != "" {
		n, err := fingerprint.Load(*e.fingerprints)
		if err != nil {
			return fmt.Errorf("fingerprints in %s: %w", *e.fingerprints, err)
		}
		fmt.Fprintf(log, "vigil: loaded %d fingerprint rules from %s\n", n, *e.fingerprints)
	}
	if *e.checks != "" {
		n, err := checks.Load(*e.checks)
		if err != nil {
			return fmt.Errorf("checks in %s: %w", *e.checks, err)
		}
		fmt.Fprintf(log, "vigil: loaded %d checks from %s\n", n, *e.checks)
	}
	return nil
}

func runChecks(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("checks", flag.ContinueOnError)
	extra := addExtensionFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := extra.load(io.Discard); err != nil {
		return err
	}
	w := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "CHECK\tKIND\tTITLE")
	all := checks.All()
	for _, c := range all {
		kind := "passive"
		if c.Active {
			kind = "active"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", c.ID, kind, c.Title)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	products := map[string]bool{}
	for _, r := range fingerprint.Rules() {
		products[r.Product] = true
	}
	rs := fingerprint.Recog()
	_, err := fmt.Fprintf(stdout, "\n%d checks, %d fingerprint rules naming %d products, and %d Recog fingerprints (%d left out: Ruby patterns Go cannot run)\n",
		len(all), len(fingerprint.Rules()), len(products), rs.Used, rs.Skipped)
	return err
}
