// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jrsamsanchez/vigil/internal/checks"
	"github.com/jrsamsanchez/vigil/internal/discovery"
	"github.com/jrsamsanchez/vigil/internal/intel"
	"github.com/jrsamsanchez/vigil/internal/model"
	"github.com/jrsamsanchez/vigil/internal/scan"
	"github.com/jrsamsanchez/vigil/internal/scope"
	"github.com/jrsamsanchez/vigil/internal/store"
)

// Intel is where CVE, KEV and EPSS data come from.
type Intel struct {
	NVD     *intel.NVD // nil turns CVE lookups off
	Cache   *intel.Cache
	KEVURL  string
	EPSSURL string
	HTTP    *http.Client
}

// Runner runs queued scans one at a time.
type Runner struct {
	Store *store.Store
	Intel Intel
	Log   *slog.Logger
	// Local is the local vulnerability database (nil: live lookups only).
	Local scan.Local
	// Credentialed signs in to hosts with the saved logins ids and returns
	// the findings from their installed packages, with network findings
	// settled by them. main sets it (credscan imports server, so server
	// cannot import credscan). Nil means credentialed scans are off.
	Credentialed func(ctx context.Context, ids []string, res *model.ScanResult) []string
	// Discovery overrides discovery options (tests).
	Discovery func(*discovery.Options)

	queue   chan string
	mu      sync.Mutex
	cancels map[string]context.CancelFunc
}

// Start begins working through the queue until ctx ends.
func (r *Runner) Start(ctx context.Context) {
	r.queue = make(chan string, 64)
	r.cancels = map[string]context.CancelFunc{}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case id := <-r.queue:
				r.run(ctx, id)
			}
		}
	}()
}

// Enqueue checks a request and queues it.
func (r *Runner) Enqueue(req store.ScanRequest, by string) (store.Scan, error) {
	if len(req.Targets) == 0 {
		return store.Scan{}, errors.New("list at least one address, network or host name to scan")
	}
	if _, err := discovery.ParsePorts(req.Ports); err != nil {
		return store.Scan{}, err
	}
	allow, err := r.allowlist()
	if err != nil {
		return store.Scan{}, err
	}
	// Check the scope now so people hear about it before the scan is queued.
	if _, err := allow.Expand(context.Background(), nil, req.Targets); err != nil {
		return store.Scan{}, err
	}
	sc := &store.Scan{ID: newScanID(), Request: req, Status: store.ScanQueued, By: by, Created: time.Now().UTC()}
	if err := r.Store.AddScan(sc); err != nil {
		return store.Scan{}, err
	}
	queued := *sc // the runner changes sc from now on
	select {
	case r.queue <- sc.ID:
	default:
		_ = r.Store.UpdateScan(sc.ID, func(s *store.Scan) {
			s.Status, s.Error = store.ScanFailed, "too many scans are waiting; try again later"
		})
		return queued, errors.New("too many scans are waiting; try again later")
	}
	return queued, nil
}

// Stop cancels a queued or running scan.
func (r *Runner) Stop(id string) error {
	sc, ok := r.Store.Scan(id)
	if !ok {
		return errors.New("no such scan")
	}
	switch sc.Status {
	case store.ScanQueued:
		return r.Store.UpdateScan(id, func(s *store.Scan) { s.Status, s.Finished = store.ScanStopped, time.Now().UTC() })
	case store.ScanRunning:
		r.mu.Lock()
		cancel := r.cancels[id]
		r.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		return r.Store.UpdateScan(id, func(s *store.Scan) { s.Status = store.ScanStopping })
	}
	return errors.New("the scan is not running")
}

func (r *Runner) allowlist() (*scope.Allowlist, error) {
	sc := r.Store.Scope()
	a, err := scope.New(sc.Networks, sc.Domains)
	if err != nil {
		return nil, errors.New("set the scope first: list the networks and domains you are authorized to scan on the Scope page")
	}
	return a, nil
}

func (r *Runner) run(parent context.Context, id string) {
	sc, ok := r.Store.Scan(id)
	if !ok || sc.Status != store.ScanQueued {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 12*time.Hour)
	defer cancel()
	r.mu.Lock()
	r.cancels[id] = cancel
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.cancels, id)
		r.mu.Unlock()
	}()

	fail := func(err error) {
		status := store.ScanFailed
		msg := err.Error()
		if errors.Is(err, context.Canceled) {
			status, msg = store.ScanStopped, ""
		} else if errors.Is(err, context.DeadlineExceeded) {
			msg = "the scan took more than 12 hours; split the network or scan fewer ports"
		}
		_ = r.Store.UpdateScan(id, func(s *store.Scan) { s.Status, s.Error, s.Finished = status, msg, time.Now().UTC() })
		if r.Log != nil {
			r.Log.Warn("scan ended", "scan", id, "status", status, "err", msg)
		}
	}
	allow, err := r.allowlist()
	if err != nil {
		fail(err)
		return
	}
	ports, _ := discovery.ParsePorts(sc.Request.Ports)
	d := discovery.DefaultOptions()
	d.Ports = ports
	if sc.Request.Gentle {
		d.Concurrency, d.RatePerSecond = 1, 20
	}
	if r.Discovery != nil {
		r.Discovery(&d)
	}
	_ = r.Store.UpdateScan(id, func(s *store.Scan) { s.Status, s.Started = store.ScanRunning, time.Now().UTC() })

	res, err := scan.Run(ctx, scan.Options{
		Targets: sc.Request.Targets, Skip: sc.Request.Skip, Scope: allow, Discovery: d,
		PassiveOnly: sc.Request.Passive, Local: r.Local, NVD: r.Intel.NVD, Cache: r.Intel.Cache,
		KEVURL: r.Intel.KEVURL, EPSSURL: r.Intel.EPSSURL, HTTP: r.Intel.HTTP, Log: r.Log,
		Progress: func(done, total int) { r.Store.SetProgress(id, done, total) },
	})
	if err != nil {
		fail(err)
		return
	}
	if len(sc.Request.Credentials) > 0 {
		if r.Credentialed == nil {
			res.Warnings = append(res.Warnings, "Credentialed scans are not available in this build.")
		} else {
			res.Warnings = append(res.Warnings, r.Credentialed(ctx, sc.Request.Credentials, res)...)
		}
	}
	targets, _ := allow.Expand(ctx, nil, sc.Request.Targets)
	ips := map[string]bool{}
	for _, t := range targets {
		ips[t.Addr.String()] = true
	}
	for _, s := range sc.Request.Skip {
		delete(ips, strings.TrimSpace(s))
	}
	if err := r.Store.SaveResult(id, res, covered(res, ips)); err != nil {
		fail(err)
		return
	}
	hosts := map[string]bool{}
	for _, s := range res.Services {
		hosts[s.IP] = true
	}
	kev := 0
	for _, f := range res.Findings {
		if f.KEV {
			kev++
		}
	}
	_ = r.Store.UpdateScan(id, func(s *store.Scan) {
		s.Status, s.Finished = store.ScanDone, res.FinishedAt
		s.Hosts, s.OpenPorts, s.Findings, s.KEV = len(hosts), len(res.Services), len(res.Findings), kev
		if len(res.Warnings) > 0 {
			s.Error = strings.Join(res.Warnings, " ")
		}
	})
}

// covered reports whether a scan looked for a finding again: the same
// address, a port the scan included, a check it ran, and, for a CVE, CVE
// lookups that all succeeded. Only then does a missing finding count as fixed.
func covered(res *model.ScanResult, ips map[string]bool) func(model.Finding) bool {
	ports := map[int]bool{}
	for _, p := range res.Ports {
		ports[p] = true
	}
	active := map[string]bool{}
	udp := map[int]bool{}
	for _, p := range res.UDPPorts {
		udp[p] = true
	}
	for _, c := range checks.All() {
		if c.Active {
			active[c.ID] = true
		}
	}
	settled := map[string]bool{}
	for _, ip := range res.Settled {
		settled[ip] = true
	}
	return func(f model.Finding) bool {
		if f.Port == 0 {
			// A host-level package finding is gone only when this scan
			// read the host's packages and matched them.
			return ips[f.IP] && settled[f.IP]
		}
		if !ips[f.IP] || (f.Protocol == "udp" && !udp[f.Port]) || (f.Protocol != "udp" && !ports[f.Port]) {
			return false
		}
		if f.CVE != "" {
			return res.CVEChecked
		}
		_, check, _ := cutLast(f.ID, ":")
		return !(res.Passive && active[check])
	}
}

func cutLast(s, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

func newScanID() string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b)
}
