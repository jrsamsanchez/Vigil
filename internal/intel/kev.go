// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// KEVURL is CISA's Known Exploited Vulnerabilities catalog.
const KEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// KEVEntry is one catalog record.
type KEVEntry struct {
	CVEID           string `json:"cveID"`
	VendorProject   string `json:"vendorProject"`
	Product         string `json:"product"`
	DateAdded       string `json:"dateAdded"`
	RequiredAction  string `json:"requiredAction"`
	DueDate         string `json:"dueDate"`
	KnownRansomware string `json:"knownRansomwareCampaignUse"`
}

// KEV is the loaded catalog, indexed by CVE ID.
type KEV map[string]KEVEntry

// LoadKEV fetches the catalog (cached for 12 hours).
func LoadKEV(ctx context.Context, client *http.Client, cache *Cache, url string) (KEV, error) {
	if url == "" {
		url = KEVURL
	}
	var entries []KEVEntry
	if cache == nil || !cache.Get("kev:"+url, 12*time.Hour, &entries) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "vigil-scanner")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("kev: %s", resp.Status)
		}
		var doc struct {
			Vulnerabilities []KEVEntry `json:"vulnerabilities"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxFeedBody)).Decode(&doc); err != nil {
			return nil, fmt.Errorf("kev: %w", err)
		}
		entries = doc.Vulnerabilities
		if cache != nil {
			_ = cache.Put("kev:"+url, entries)
		}
	}
	k := make(KEV, len(entries))
	for _, e := range entries {
		k[e.CVEID] = e
	}
	return k, nil
}

// maxFeedBody bounds a KEV or EPSS answer (the KEV catalog is about 1.5 MB).
var maxFeedBody int64 = 64 << 20
