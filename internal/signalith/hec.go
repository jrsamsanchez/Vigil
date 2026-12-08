// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package signalith

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Sender posts events to a Signalith HEC intake
// (POST /services/collector/event) with an agent token.
type Sender struct {
	URL   string // such as https://signalith.example:9000
	Token string
	HTTP  *http.Client
}

// maxBatch keeps each request well under Signalith's 16 MB / 200,000 event limits.
const maxBatch = 5000

// Send posts events in gzip-compressed batches. A 503 is retried after its
// Retry-After delay, as Signalith asks of HEC senders; Signalith does not
// store a request twice when it is sent again.
func (s *Sender) Send(ctx context.Context, events []Event) error {
	if !strings.HasPrefix(s.URL, "https://") && !strings.HasPrefix(s.URL, "http://localhost") && !strings.HasPrefix(s.URL, "http://127.0.0.1") {
		return fmt.Errorf("signalith address must use https: %s", s.URL)
	}
	client := s.HTTP
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	for i := 0; i < len(events); i += maxBatch {
		batch := events[i:min(i+maxBatch, len(events))]
		var body bytes.Buffer
		zw := gzip.NewWriter(&body)
		enc := json.NewEncoder(zw)
		for _, e := range batch {
			if err := enc.Encode(e); err != nil {
				return err
			}
		}
		if err := zw.Close(); err != nil {
			return err
		}
		if err := s.post(ctx, client, body.Bytes()); err != nil {
			return err
		}
	}
	return nil
}

func (s *Sender) post(ctx context.Context, client *http.Client, body []byte) error {
	url := strings.TrimSuffix(s.URL, "/") + "/services/collector/event"
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Splunk "+s.Token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusOK:
			return nil
		case resp.StatusCode == http.StatusServiceUnavailable && attempt < 5:
			wait := 5 * time.Second
			if d, err := time.ParseDuration(resp.Header.Get("Retry-After") + "s"); err == nil && d > 0 && d < 5*time.Minute {
				wait = d
			}
			select {
			case <-time.After(wait):
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		default:
			return fmt.Errorf("signalith refused the events: %s: %s", resp.Status, strings.TrimSpace(string(msg)))
		}
	}
}
