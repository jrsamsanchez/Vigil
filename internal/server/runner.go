// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jrsamsanchez/vigil/internal/checks"
	"github.com/jrsamsanchez/vigil/internal/discovery"
	"github.com/jrsamsanchez/vigil/internal/fleet"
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

// MaxWaiting is how many scans may be queued or running at once.
const MaxWaiting = 64

// MaxAttempts is how many times a part is started before it fails: a
// part whose scanner stops answering goes back to the queue.
const MaxAttempts = 3

// Runner runs scans. Each scan is split into parts (see fleet.Plan): the
// server runs its own parts one at a time, and scanners take theirs when
// they poll. When every part has ended, the server matches what they
// found to vulnerabilities and saves the result.
type Runner struct {
	Store *store.Store
	Intel Intel
	Log   *slog.Logger
	// Local is the local vulnerability database (nil: live lookups only).
	Local scan.Local
	// Collect runs a part on this server. main sets it so that parts also
	// sign in to hosts (credscan imports server, so server cannot import
	// credscan). Nil runs network-only parts with scan.Collect.
	Collect fleet.RunFunc
	// Credentialed matches the inventories a scan read to advisories,
	// adds the package findings, settles version-only network findings
	// and returns warnings. Nil means credentialed scans are off.
	Credentialed func(ctx context.Context, res *model.ScanResult) []string
	// Logins returns saved logins with their secrets, for a scanner's job.
	Logins func(ids []string) (json.RawMessage, error)
	// Fleet is the scanners that joined. Nil: this server scans alone.
	Fleet *fleet.Registry
	// Wake tells scanners waiting for work that there is some.
	Wake func()
	// Discovery overrides discovery options (tests).
	Discovery func(*discovery.Options)

	ctx      context.Context
	mu       sync.Mutex
	kick     chan struct{}
	cancels  map[string]context.CancelFunc // local jobs
	partials map[string]map[string]*model.ScanResult
	started  bool
}

// Start begins running this server's parts until ctx ends.
func (r *Runner) Start(ctx context.Context) {
	r.mu.Lock()
	r.ctx = ctx
	r.kick = make(chan struct{}, 1)
	r.cancels = map[string]context.CancelFunc{}
	r.partials = map[string]map[string]*model.ScanResult{}
	r.started = true
	r.mu.Unlock()
	go func() {
		for {
			jobs := r.Assign(fleet.Local, 1)
			if len(jobs) == 0 {
				select {
				case <-ctx.Done():
					return
				case <-r.kick:
				}
				continue
			}
			r.runLocal(ctx, jobs[0])
		}
	}()
}

func (r *Runner) log() *slog.Logger {
	if r.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return r.Log
}

// notify wakes this server's worker and the scanners.
func (r *Runner) notify() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
	if r.Wake != nil {
		r.Wake()
	}
}

// Enqueue checks a request, splits it into parts and queues it.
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
	var workers []fleet.Worker
	local := true
	if r.Fleet != nil {
		workers, local = r.Fleet.Workers()
	} else if req.Scanner != "" && req.Scanner != fleet.Local {
		return store.Scan{}, errors.New("this server has no scanners")
	}
	plans, err := fleet.Plan(context.Background(), allow, nil, req.Targets, req.Scanner, workers, local)
	if err != nil {
		return store.Scan{}, err
	}
	waiting := 0
	for _, s := range r.Store.Scans() {
		if s.Status == store.ScanQueued || s.Status == store.ScanRunning || s.Status == store.ScanStopping {
			waiting++
		}
	}
	if waiting >= MaxWaiting {
		return store.Scan{}, errors.New("too many scans are waiting; try again later")
	}
	sc := &store.Scan{ID: newScanID(), Request: req, Status: store.ScanQueued, By: by, Created: time.Now().UTC()}
	for i, p := range plans {
		sc.Parts = append(sc.Parts, store.Part{ID: "p" + strconv.Itoa(i+1), Targets: p.Targets, Workers: p.Workers, Status: store.ScanQueued})
	}
	r.mu.Lock()
	err = r.Store.AddScan(sc)
	r.mu.Unlock()
	if err != nil {
		return store.Scan{}, err
	}
	queued, _ := r.Store.Scan(sc.ID)
	r.notify()
	return queued, nil
}

// Stop cancels a queued or running scan.
func (r *Runner) Stop(id string) error {
	r.mu.Lock()
	sc, ok := r.Store.Scan(id)
	if !ok {
		r.mu.Unlock()
		return errors.New("no such scan")
	}
	if sc.Status != store.ScanQueued && sc.Status != store.ScanRunning {
		r.mu.Unlock()
		return errors.New("the scan is not running")
	}
	running := false
	now := time.Now().UTC()
	_ = r.Store.UpdateScan(id, func(s *store.Scan) {
		for i := range s.Parts {
			p := &s.Parts[i]
			switch p.Status {
			case store.ScanQueued:
				p.Status, p.Finished = store.ScanStopped, now
			case store.ScanRunning:
				p.Status = store.ScanStopping
				running = true
			}
		}
		if running {
			s.Status = store.ScanStopping
		} else {
			s.Status, s.Finished = store.ScanStopped, now
		}
	})
	for _, p := range sc.Parts {
		if cancel := r.cancels[jobID(id, p.ID)]; cancel != nil {
			cancel()
		}
	}
	delete(r.partials, id)
	r.mu.Unlock()
	return nil
}

func jobID(scanID, part string) string { return scanID + "/" + part }

func splitJob(job string) (scanID, part string, ok bool) {
	return strings.Cut(job, "/")
}

func (r *Runner) allowlist() (*scope.Allowlist, error) {
	sc := r.Store.Scope()
	a, err := scope.New(sc.Networks, sc.Domains)
	if err != nil {
		return nil, errors.New("set the scope first: list the networks and domains you are authorized to scan on the Scope page")
	}
	return a, nil
}

// Assign implements fleet.Work: it hands a worker the oldest queued parts
// it may run.
func (r *Runner) Assign(worker string, free int) []fleet.Job {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started || free <= 0 {
		return nil
	}
	scans := r.Store.Scans()
	slices.Reverse(scans) // oldest first
	var jobs []fleet.Job
	sc := r.Store.Scope()
	for _, s := range scans {
		if s.Status != store.ScanQueued && s.Status != store.ScanRunning {
			continue
		}
		for _, p := range s.Parts {
			if len(jobs) >= free {
				return jobs
			}
			if p.Status != store.ScanQueued || !slices.Contains(p.Workers, worker) {
				continue
			}
			now := time.Now().UTC()
			_ = r.Store.UpdateScan(s.ID, func(x *store.Scan) {
				for i := range x.Parts {
					if q := &x.Parts[i]; q.ID == p.ID {
						q.Status, q.Worker, q.Started, q.Error = store.ScanRunning, worker, now, ""
						q.ProbesDone, q.ProbesAll = 0, 0
						q.Attempts++
					}
				}
				if x.Status == store.ScanQueued {
					x.Status, x.Started = store.ScanRunning, now
				}
			})
			job := fleet.Job{ID: jobID(s.ID, p.ID), Targets: p.Targets, Skip: s.Request.Skip, Ports: s.Request.Ports,
				Gentle: s.Request.Gentle, Passive: s.Request.Passive, Credentials: s.Request.Credentials,
				Scope: fleet.Scope{Networks: sc.Networks, Domains: sc.Domains}}
			if worker != fleet.Local && len(job.Credentials) > 0 && r.Logins != nil {
				logins, err := r.Logins(job.Credentials)
				if err != nil {
					r.log().Warn("saved logins could not be sent to a scanner", "scan", s.ID, "err", err)
				}
				job.Logins = logins
			}
			jobs = append(jobs, job)
		}
	}
	return jobs
}

// Reconcile implements fleet.Work.
func (r *Runner) Reconcile(worker string, running []string) (stop []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	mine := map[string]string{} // job -> status, for parts this worker runs
	for _, s := range r.Store.Scans() {
		for _, p := range s.Parts {
			if p.Worker == worker && (p.Status == store.ScanRunning || p.Status == store.ScanStopping) {
				mine[jobID(s.ID, p.ID)] = p.Status
			}
		}
	}
	for _, j := range running {
		if st, ok := mine[j]; !ok || st == store.ScanStopping {
			stop = append(stop, j)
		}
	}
	var gone []string
	for j := range mine {
		if !slices.Contains(running, j) {
			gone = append(gone, j)
		}
	}
	r.giveBackLocked(gone, "")
	return stop
}

// Progress implements fleet.Work.
func (r *Runner) Progress(worker, job string, p fleet.Progress) bool {
	scanID, part, ok := splitJob(job)
	if !ok {
		return true
	}
	sc, ok := r.Store.Scan(scanID)
	if !ok {
		return true
	}
	for _, x := range sc.Parts {
		if x.ID == part {
			if x.Worker != worker || x.Status != store.ScanRunning {
				return true
			}
			r.Store.SetPartProgress(scanID, part, p.Done, p.Total)
			return false
		}
	}
	return true
}

// Lost implements fleet.Work: the worker's running parts go back to the
// queue, or fail after MaxAttempts.
func (r *Runner) Lost(worker string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var jobs []string
	for _, s := range r.Store.Scans() {
		for _, p := range s.Parts {
			if p.Worker == worker && (p.Status == store.ScanRunning || p.Status == store.ScanStopping) {
				jobs = append(jobs, jobID(s.ID, p.ID))
			}
		}
	}
	r.giveBackLocked(jobs, "its scanner stopped answering")
}

// giveBackLocked puts running parts back in the queue (a stopping part
// counts as stopped). why is said when a part fails for good.
func (r *Runner) giveBackLocked(jobs []string, why string) {
	if why == "" {
		why = "its scanner lost it"
	}
	requeued := false
	var ended []string
	for _, j := range jobs {
		scanID, part, _ := splitJob(j)
		now := time.Now().UTC()
		_ = r.Store.UpdateScan(scanID, func(s *store.Scan) {
			for i := range s.Parts {
				p := &s.Parts[i]
				if p.ID != part {
					continue
				}
				switch {
				case p.Status == store.ScanStopping:
					p.Status, p.Finished = store.ScanStopped, now
				case p.Attempts >= MaxAttempts:
					p.Status, p.Finished = store.ScanFailed, now
					p.Error = fmt.Sprintf("the part was started %d times and %s each time", p.Attempts, why)
				default:
					p.Status, p.Worker, p.ProbesDone, p.ProbesAll = store.ScanQueued, "", 0, 0
					requeued = true
				}
			}
		})
		ended = append(ended, scanID)
	}
	for _, id := range ended {
		r.maybeFinishLocked(id)
	}
	if requeued {
		go r.notify()
	}
}

// Finish implements fleet.Work.
func (r *Runner) Finish(worker, job string, o fleet.Outcome) error {
	scanID, part, ok := splitJob(job)
	if !ok {
		return errors.New("no such part")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	sc, ok := r.Store.Scan(scanID)
	if !ok {
		return errors.New("the scan was deleted")
	}
	i := slices.IndexFunc(sc.Parts, func(p store.Part) bool { return p.ID == part })
	if i < 0 {
		return errors.New("no such part")
	}
	p := sc.Parts[i]
	if p.Worker != worker || (p.Status != store.ScanRunning && p.Status != store.ScanStopping) {
		return errors.New("this part is no longer this scanner's: it was stopped, or given to another worker")
	}
	now := time.Now().UTC()
	status, msg := store.ScanDone, ""
	switch {
	case o.Stopped || p.Status == store.ScanStopping:
		status = store.ScanStopped
	case o.Error != "":
		status, msg = store.ScanFailed, o.Error
	case o.Result == nil:
		status, msg = store.ScanFailed, "the scanner sent no result"
	}
	if status == store.ScanDone && worker != fleet.Local {
		// A scanner reports on its own part only: anything about an
		// address outside it is dropped.
		if allow, err := r.allowlist(); err == nil {
			keepPart(o.Result, p.Targets, allow)
		}
	}
	if status == store.ScanDone {
		if r.partials[scanID] == nil {
			r.partials[scanID] = map[string]*model.ScanResult{}
		}
		r.partials[scanID][part] = o.Result
	}
	_ = r.Store.UpdateScan(scanID, func(s *store.Scan) {
		q := &s.Parts[i]
		q.Status, q.Error, q.Finished = status, msg, now
		if status == store.ScanDone && q.ProbesAll > 0 {
			q.ProbesDone = q.ProbesAll
		}
	})
	r.maybeFinishLocked(scanID)
	return nil
}

// maybeFinishLocked ends a scan once none of its parts is queued or
// running: stopped, failed, or analysed and saved.
func (r *Runner) maybeFinishLocked(scanID string) {
	sc, ok := r.Store.Scan(scanID)
	if !ok || (sc.Status != store.ScanQueued && sc.Status != store.ScanRunning && sc.Status != store.ScanStopping) {
		return
	}
	for _, p := range sc.Parts {
		if p.Status == store.ScanQueued || p.Status == store.ScanRunning || p.Status == store.ScanStopping {
			return
		}
	}
	now := time.Now().UTC()
	partials := r.partials[scanID]
	delete(r.partials, scanID)
	if sc.Status == store.ScanStopping || allStatus(sc.Parts, store.ScanStopped) {
		_ = r.Store.UpdateScan(scanID, func(s *store.Scan) { s.Status, s.Finished = store.ScanStopped, now })
		r.log().Info("scan stopped", "scan", scanID)
		return
	}
	var done []store.Part
	var errs []string
	for _, p := range sc.Parts {
		switch p.Status {
		case store.ScanDone:
			if partials[p.ID] != nil {
				done = append(done, p)
			}
		case store.ScanFailed:
			errs = append(errs, r.partError(sc, p))
		}
	}
	if len(done) == 0 {
		msg := strings.Join(errs, " ")
		if len(sc.Parts) == 1 && len(errs) == 1 {
			msg = sc.Parts[0].Error
		}
		_ = r.Store.UpdateScan(scanID, func(s *store.Scan) { s.Status, s.Error, s.Finished = store.ScanFailed, msg, now })
		r.log().Warn("scan ended", "scan", scanID, "status", store.ScanFailed, "err", msg)
		return
	}
	// Matching CVEs may take a while with live lookups: do it outside the
	// lock. The scan stays running until it is saved.
	results := make([]*model.ScanResult, 0, len(done))
	for _, p := range done {
		results = append(results, partials[p.ID])
	}
	go r.analyse(sc, done, results, errs)
}

func (r *Runner) partError(sc store.Scan, p store.Part) string {
	if len(sc.Parts) == 1 {
		return p.Error
	}
	return fmt.Sprintf("Part %s (%s, %s) was not scanned: %s", p.ID, r.workerName(p.Worker), plural(len(p.Targets), "target"), p.Error)
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

func (r *Runner) workerName(id string) string {
	if id == fleet.Local || id == "" {
		return "this server"
	}
	if r.Fleet != nil {
		if v, ok := r.Fleet.Get(id); ok {
			return "scanner " + v.Name
		}
	}
	return "a removed scanner"
}

func allStatus(parts []store.Part, st string) bool {
	for _, p := range parts {
		if p.Status != st {
			return false
		}
	}
	return len(parts) > 0
}

// analyse merges the parts' results, matches them to vulnerabilities and
// saves the scan.
func (r *Runner) analyse(sc store.Scan, done []store.Part, results []*model.ScanResult, errs []string) {
	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	id := sc.ID
	fail := func(err error) {
		_ = r.Store.UpdateScan(id, func(s *store.Scan) {
			s.Status, s.Error, s.Finished = store.ScanFailed, err.Error(), time.Now().UTC()
		})
		r.log().Warn("scan ended", "scan", id, "status", store.ScanFailed, "err", err)
	}
	res := model.Merge(results)
	res.Targets = sc.Request.Targets
	res.Warnings = append(errs, res.Warnings...)
	scan.Analyze(ctx, scan.Options{Local: r.Local, NVD: r.Intel.NVD, Cache: r.Intel.Cache,
		KEVURL: r.Intel.KEVURL, EPSSURL: r.Intel.EPSSURL, HTTP: r.Intel.HTTP, Log: r.Log}, res)
	if len(sc.Request.Credentials) > 0 {
		if r.Credentialed == nil {
			res.Warnings = append(res.Warnings, "Credentialed scans are not available in this build.")
		} else {
			res.Warnings = append(res.Warnings, r.Credentialed(ctx, res)...)
		}
	}
	// Only the addresses of parts that finished were looked at again: a
	// finding elsewhere is not fixed because its part failed.
	allow, err := r.allowlist()
	if err != nil {
		fail(err)
		return
	}
	ips := map[string]bool{}
	for _, p := range done {
		targets, _ := allow.Expand(ctx, nil, p.Targets)
		for _, t := range targets {
			ips[t.Addr.String()] = true
		}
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
		s.Status, s.Finished = store.ScanDone, time.Now().UTC()
		s.Hosts, s.OpenPorts, s.Findings, s.KEV = len(hosts), len(res.Services), len(res.Findings), kev
		if len(res.Warnings) > 0 {
			s.Error = strings.Join(res.Warnings, " ")
		}
	})
	r.log().Info("scan done", "scan", id, "parts", len(sc.Parts), "hosts", len(hosts), "findings", len(res.Findings))
}

// keepPart drops from a scanner's result what is not about its part's
// addresses. A host name in the part may resolve differently inside the
// scanner's zone, so for a part with names anything inside the scope is
// kept.
func keepPart(res *model.ScanResult, targets []string, allow *scope.Allowlist) {
	var nets []netip.Prefix
	names := false
	for _, t := range targets {
		if p, err := netip.ParsePrefix(t); err == nil {
			nets = append(nets, p.Masked())
		} else if a, err := netip.ParseAddr(t); err == nil {
			nets = append(nets, netip.PrefixFrom(a, a.BitLen()))
		} else {
			names = true
		}
	}
	ok := func(ip string) bool {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			return false
		}
		a = a.Unmap()
		if !allow.AllowsIP(a) {
			return false
		}
		if names {
			return true
		}
		for _, p := range nets {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	res.Services = slices.DeleteFunc(res.Services, func(s model.Service) bool { return !ok(s.IP) })
	res.Findings = slices.DeleteFunc(res.Findings, func(f model.Finding) bool { return !ok(f.IP) })
	res.Inventories = slices.DeleteFunc(res.Inventories, func(i *model.Inventory) bool { return i == nil || !ok(i.IP) })
	res.Settled = slices.DeleteFunc(res.Settled, func(ip string) bool { return !ok(ip) })
}

// JobOptions turns a job into the options of scan.Collect.
func JobOptions(job fleet.Job, tune func(*discovery.Options)) (scan.Options, error) {
	allow, err := scope.New(job.Scope.Networks, job.Scope.Domains)
	if err != nil {
		return scan.Options{}, fmt.Errorf("the scope sent with the scan is not usable: %w", err)
	}
	ports, err := discovery.ParsePorts(job.Ports)
	if err != nil {
		return scan.Options{}, err
	}
	d := discovery.DefaultOptions()
	d.Ports = ports
	if job.Gentle {
		d.Concurrency, d.RatePerSecond = 1, 20
	}
	if tune != nil {
		tune(&d)
	}
	return scan.Options{Targets: job.Targets, Skip: job.Skip, Scope: allow, Discovery: d, PassiveOnly: job.Passive}, nil
}

func (r *Runner) runLocal(parent context.Context, job fleet.Job) {
	ctx, cancel := context.WithTimeout(parent, 12*time.Hour)
	defer cancel()
	r.mu.Lock()
	r.cancels[job.ID] = cancel
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.cancels, job.ID)
		r.mu.Unlock()
	}()
	scanID, part, _ := splitJob(job.ID)
	progress := func(done, total int) { r.Store.SetPartProgress(scanID, part, done, total) }
	var res *model.ScanResult
	var err error
	if r.Collect != nil {
		res, err = r.Collect(ctx, job, progress)
	} else {
		var o scan.Options
		if o, err = JobOptions(job, r.Discovery); err == nil {
			o.Log, o.Progress = r.Log, progress
			res, err = scan.Collect(ctx, o)
		}
	}
	if parent.Err() != nil {
		return
	}
	out := fleet.Outcome{Result: res}
	switch {
	case errors.Is(err, context.Canceled):
		out = fleet.Outcome{Stopped: true}
	case errors.Is(err, context.DeadlineExceeded):
		out = fleet.Outcome{Error: "the scan took more than 12 hours; split the network or scan fewer ports"}
	case err != nil:
		out = fleet.Outcome{Error: err.Error()}
	}
	if err := r.Finish(fleet.Local, job.ID, out); err != nil {
		r.log().Warn("scan part result dropped", "job", job.ID, "err", err)
	}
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
