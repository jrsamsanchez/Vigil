// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package signalith

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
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
	if err := CheckURL(s.URL); err != nil {
		return err
	}
	client := &http.Client{Timeout: 60 * time.Second}
	if s.HTTP != nil {
		c := *s.HTTP
		client = &c
	}
	// The token goes in a header on every request: never follow a redirect,
	// which could carry it to another host or to plain http.
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("signalith answered with a redirect; give its final address")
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

// CheckURL accepts an https address, or plain http only to this machine
// (localhost or a loopback address), since the token travels with each
// request. Prefix checks are not enough: http://localhost.evil.example
// starts with http://localhost.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" {
		return fmt.Errorf("signalith address is not a plain http(s) URL: %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if strings.EqualFold(h, "localhost") {
			return nil
		}
		if ip, err := netip.ParseAddr(h); err == nil && ip.Unmap().IsLoopback() {
			return nil
		}
		return fmt.Errorf("signalith address must use https (plain http is allowed only to localhost): %s", u.Redacted())
	default:
		return fmt.Errorf("signalith address must use https: %s", u.Redacted())
	}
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
