// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package vulndb is Vigil's local vulnerability database. It syncs public
// sources once a day into the data folder (NVD CVEs, CISA KEV, FIRST EPSS,
// OSV distribution advisories and Microsoft security updates), so scans
// match offline and never wait on the NVD's rate limits.
package vulndb

import (
	"context"

	"github.com/jrsamsanchez/vigil/internal/intel"
	"github.com/jrsamsanchez/vigil/internal/model"
)

// Querier is what scans ask the database. Every method answers from the
// local copy only and never reaches the network.
type Querier interface {
	// ProductCVEs returns every CVE whose vulnerable configurations name
	// the product, with only that product's version criteria, exactly as
	// intel.NVD.Product does (so CVE.Applies works the same).
	ProductCVEs(ctx context.Context, part, vendor, product string) ([]intel.CVE, error)
	// KEV and EPSS look one CVE up.
	KEV(cve string) (intel.KEVEntry, bool)
	EPSS(cve string) (intel.EPSSScore, bool)
	// PackageVulns matches a Linux or macOS inventory's packages against
	// its distribution's advisories. Only CVEs with a fixed version newer
	// than the installed one are returned (an unfixed CVE has no update to
	// install, as in Signalith).
	PackageVulns(ctx context.Context, inv *model.Inventory) ([]model.PackageVuln, error)
	// WindowsVulns matches a Windows inventory (product, build, KBs)
	// against Microsoft's security updates: a CVE applies when its fixing
	// update is missing.
	WindowsVulns(ctx context.Context, inv *model.Inventory) ([]model.PackageVuln, error)
	// Status says what each source holds and when it last synced.
	Status() []SourceStatus
}

// SourceStatus describes one synced source.
type SourceStatus struct {
	Name     string `json:"name"`     // "nvd", "kev", "epss", "osv:Debian:12", "microsoft"
	Records  int    `json:"records"`  // CVEs, advisories or scores held
	Synced   string `json:"synced"`   // RFC 3339 time of the last good sync, "" if never
	Error    string `json:"error"`    // last sync error, "" if none
	Location string `json:"location"` // where it syncs from (URL or local path)
}
