// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// EPSSURL is FIRST's Exploit Prediction Scoring System API.
const EPSSURL = "https://api.first.org/data/v1/epss"

// EPSSScore is the probability (0..1) that a CVE is exploited in the next 30 days.
type EPSSScore struct {
	EPSS       float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
}

// LoadEPSS returns scores for the given CVEs, querying in batches of 100.
func LoadEPSS(ctx context.Context, client *http.Client, cache *Cache, base string, cves []string) (map[string]EPSSScore, error) {
	if base == "" {
		base = EPSSURL
	}
	out := map[string]EPSSScore{}
	var missing []string
	for _, c := range cves {
		var s EPSSScore
		if cache != nil && cache.Get("epss:"+c, 24*time.Hour, &s) {
			out[c] = s
		} else {
			missing = append(missing, c)
		}
	}
	for i := 0; i < len(missing); i += 100 {
		batch := missing[i:min(i+100, len(missing))]
		u := base + "?" + url.Values{"cve": {strings.Join(batch, ",")}}.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return out, err
		}
		req.Header.Set("User-Agent", "vigil-scanner")
		resp, err := client.Do(req)
		if err != nil {
			return out, err
		}
		var doc struct {
			Data []struct {
				CVE        string `json:"cve"`
				EPSS       string `json:"epss"`
				Percentile string `json:"percentile"`
			} `json:"data"`
		}
		err = func() error {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("epss: %s", resp.Status)
			}
			return json.NewDecoder(io.LimitReader(resp.Body, maxFeedBody)).Decode(&doc)
		}()
		if err != nil {
			return out, err
		}
		for _, d := range doc.Data {
			e, _ := strconv.ParseFloat(d.EPSS, 64)
			p, _ := strconv.ParseFloat(d.Percentile, 64)
			s := EPSSScore{EPSS: e, Percentile: p}
			out[d.CVE] = s
			if cache != nil {
				_ = cache.Put("epss:"+d.CVE, s)
			}
		}
	}
	return out, nil
}
