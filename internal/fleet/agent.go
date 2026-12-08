// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
	"github.com/jrsamsanchez/vigil/internal/store"
)

// ConfigFile is the scanner's file in its data folder: the server it
// joined, the server's key pin and its own key.
const ConfigFile = "scanner.json"

// Config is what a scanner keeps after joining.
type Config struct {
	Server string    `json:"server"`
	Pin    string    `json:"pin"`
	ID     string    `json:"id"`
	Name   string    `json:"name"`
	Key    string    `json:"key"`
	Joined time.Time `json:"joined"`
}

// LoadConfig reads dir/scanner.json.
func LoadConfig(dir string) (Config, error) {
	b, err := os.ReadFile(filepath.Join(dir, ConfigFile))
	if errors.Is(err, os.ErrNotExist) {
		return Config{}, fmt.Errorf("this computer has not joined a Vigil server yet (no %s in %s): run \"vigil join\" with a line from the server's Scanners page first", ConfigFile, dir)
	}
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", filepath.Join(dir, ConfigFile), err)
	}
	if c.Server == "" || c.Key == "" || c.Pin == "" {
		return Config{}, fmt.Errorf("%s is incomplete: join again", filepath.Join(dir, ConfigFile))
	}
	return c, nil
}

func (c Config) client(timeout time.Duration) (*http.Client, error) {
	u, err := url.Parse(c.Server)
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = PinnedTLS(u.Hostname(), c.Pin)
	// Scanners talk to their server directly: a proxy would need to be
	// trusted with the scanner's key, so the environment's proxy is not
	// used.
	tr.Proxy = nil
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

// ThisHello describes this computer.
func ThisHello(version string, slots int) Hello {
	host, _ := os.Hostname()
	h := Hello{Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH, Hostname: host, Slots: slots}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.IsLoopback() || n.IP.IsLinkLocalUnicast() {
				continue
			}
			h.Addrs = append(h.Addrs, n.String())
		}
	}
	sort.Strings(h.Addrs)
	return h
}

// Join uses a join token: it checks the server's key, asks the server to
// add this computer as a scanner and saves the answer in dir. A computer
// that joined before keeps its old file until the new join succeeds.
func Join(ctx context.Context, tok JoinToken, name, dir string, hello Hello) (Config, error) {
	c := Config{Server: tok.URL, Pin: tok.Pin}
	hc, err := c.client(time.Minute)
	if err != nil {
		return Config{}, err
	}
	body, _ := json.Marshal(joinRequest{Secret: tok.Secret, Name: name, Hello: hello})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tok.URL+"/api/scanner/v1/join", bytes.NewReader(body))
	if err != nil {
		return Config{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return Config{}, fmt.Errorf("could not reach the Vigil server at %s: %w. Check that it runs with --listen :8443 (not only on 127.0.0.1) and that a firewall lets this computer reach it", tok.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Config{}, apiError(resp)
	}
	var ans JoinAnswer
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&ans); err != nil {
		return Config{}, fmt.Errorf("the server's answer could not be read: %w", err)
	}
	c.ID, c.Name, c.Key, c.Joined = ans.ID, ans.Name, ans.Key, time.Now().UTC()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Config{}, err
	}
	b, _ := json.MarshalIndent(c, "", " ")
	if err := store.WriteFile(filepath.Join(dir, ConfigFile), b); err != nil {
		return Config{}, err
	}
	return c, nil
}

func apiError(resp *http.Response) error {
	var e struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e)
	if e.Error == "" {
		e.Error = resp.Status
	}
	return &StatusError{Code: resp.StatusCode, Msg: e.Error}
}

// StatusError is an error answer from the server.
type StatusError struct {
	Code int
	Msg  string
}

func (e *StatusError) Error() string { return e.Msg }

// RunFunc runs one job on a scanner and returns what it found.
type RunFunc func(ctx context.Context, job Job, progress func(done, total int)) (*model.ScanResult, error)

// Agent is the scanner's side: it polls the server, runs jobs and sends
// back results.
type Agent struct {
	Config  Config
	Version string
	Slots   int // jobs at once; 1 when 0
	Run     RunFunc
	Log     *slog.Logger

	mu      sync.Mutex
	running map[string]context.CancelFunc
}

// Loop polls until ctx ends, or the server no longer knows this scanner.
func (a *Agent) Loop(ctx context.Context) error {
	log := a.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	slots := max(a.Slots, 1)
	a.running = map[string]context.CancelFunc{}
	hc, err := a.Config.client(PollWait + 30*time.Second)
	if err != nil {
		return err
	}
	log.Info("Vigil scanner is running", "server", a.Config.Server, "name", a.Config.Name, "jobs_at_once", slots)
	backoff := time.Second
	var wg sync.WaitGroup
	defer wg.Wait()
	connected := false
	for ctx.Err() == nil {
		hello := ThisHello(a.Version, slots)
		hello.Running = a.runningIDs()
		var ans PollAnswer
		path := "/api/scanner/v1/poll"
		if !connected {
			path += "?wait=0"
		}
		err := a.post(ctx, hc, path, hello, &ans, false)
		var se *StatusError
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.As(err, &se) && se.Code == http.StatusUnauthorized:
			a.stopAll()
			return err
		case err != nil:
			if connected || backoff == time.Second {
				log.Warn("could not reach the Vigil server; trying again", "server", a.Config.Server, "err", err)
			}
			connected = false
			sleep(ctx, backoff)
			backoff = min(backoff*2, time.Minute)
			continue
		}
		if !connected {
			log.Info("connected to the Vigil server", "server", a.Config.Server, "name", ans.Name)
			connected = true
		}
		backoff = time.Second
		if ans.Name != "" {
			a.Config.Name = ans.Name
		}
		for _, id := range ans.Stop {
			a.cancel(id)
		}
		for _, job := range ans.Jobs {
			jctx, cancel := context.WithTimeout(ctx, 12*time.Hour)
			a.mu.Lock()
			if _, dup := a.running[job.ID]; dup {
				a.mu.Unlock()
				cancel()
				continue
			}
			a.running[job.ID] = cancel
			a.mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				a.runJob(ctx, jctx, hc, job, log)
			}()
		}
	}
	return nil
}

func (a *Agent) runningIDs() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, 0, len(a.running))
	for id := range a.running {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (a *Agent) cancel(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c := a.running[id]; c != nil {
		c()
	}
}

func (a *Agent) stopAll() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, c := range a.running {
		c()
	}
}

func (a *Agent) runJob(ctx, jctx context.Context, hc *http.Client, job Job, log *slog.Logger) {
	defer func() {
		a.mu.Lock()
		if c := a.running[job.ID]; c != nil {
			c()
		}
		delete(a.running, job.ID)
		a.mu.Unlock()
	}()
	log.Info("scan part started", "job", job.ID, "targets", len(job.Targets))
	start := time.Now()
	var pmu sync.Mutex
	last := time.Time{}
	progress := func(done, total int) {
		pmu.Lock()
		if time.Since(last) < 3*time.Second && done != total {
			pmu.Unlock()
			return
		}
		last = time.Now()
		pmu.Unlock()
		var ans struct {
			Stop bool `json:"stop"`
		}
		if err := a.post(jctx, hc, "/api/scanner/v1/progress", progressRequest{Job: job.ID, Progress: Progress{Done: done, Total: total}}, &ans, false); err == nil && ans.Stop {
			a.cancel(job.ID)
		}
	}
	res, err := a.Run(jctx, job, progress)
	out := Outcome{Result: res}
	if err != nil {
		out.Result = nil
		out.Error = err.Error()
		if errors.Is(err, context.Canceled) && ctx.Err() == nil {
			out.Stopped, out.Error = true, ""
		}
		if errors.Is(err, context.DeadlineExceeded) {
			out.Error = "the part took more than 12 hours; split the network or scan fewer ports"
		}
	}
	if ctx.Err() != nil {
		// Vigil is stopping: the server gives the part to another worker
		// once this scanner stops answering.
		return
	}
	log.Info("scan part ended", "job", job.ID, "took", time.Since(start).Round(time.Second), "err", out.Error, "stopped", out.Stopped)
	// Keep trying to deliver for an hour: the result is worth it.
	backoff := 2 * time.Second
	deadline := time.Now().Add(time.Hour)
	for {
		err := a.post(ctx, hc, "/api/scanner/v1/result", resultRequest{Job: job.ID, Outcome: out}, nil, true)
		var se *StatusError
		if err == nil || ctx.Err() != nil {
			return
		}
		if errors.As(err, &se) && se.Code < 500 {
			log.Warn("the server did not take the result", "job", job.ID, "err", err)
			return
		}
		if time.Now().After(deadline) {
			log.Warn("gave up sending a result", "job", job.ID, "err", err)
			return
		}
		log.Warn("could not send a result; trying again", "job", job.ID, "err", err)
		sleep(ctx, backoff)
		backoff = min(backoff*2, time.Minute)
	}
}

func (a *Agent) post(ctx context.Context, hc *http.Client, path string, in, out any, zip bool) error {
	var buf bytes.Buffer
	if zip {
		zw := gzip.NewWriter(&buf)
		if err := json.NewEncoder(zw).Encode(in); err != nil {
			return err
		}
		if err := zw.Close(); err != nil {
			return err
		}
	} else if err := json.NewEncoder(&buf).Encode(in); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Config.Server+path, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+a.Config.Key)
	if zip {
		req.Header.Set("Content-Encoding", "gzip")
	}
	c := hc
	if zip {
		// Uploading a large result may take longer than a poll.
		cc := *hc
		cc.Timeout = 15 * time.Minute
		c = &cc
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return apiError(resp)
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(out)
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// IsRemoved reports whether err means the server no longer knows this
// scanner, so trying again is pointless.
func IsRemoved(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Code == http.StatusUnauthorized
}
