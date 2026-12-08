// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package fleet lets one Vigil server hand scans to Vigil scanners, the
// way Signalith adds scanners to its cluster: a scanner is the same vigil
// binary, run as "vigil scanner" on a computer inside a network zone or
// next to the server for more capacity.
//
// Vigil keeps working alone: with no scanner joined, the server scans
// everything itself, exactly as before. Joining needs no settings file:
//
//  1. On the server's Scanners page, "Add a scanner" makes a line that
//     holds a join token. The token works once, for 60 minutes, and also
//     carries the server's address and the SHA-256 of its TLS public key,
//     so the scanner can check it reaches the right server even though the
//     certificate is self-signed.
//  2. "vigil join" on the new computer sends the token to the server, which
//     answers with the scanner's own key. Only a hash of that key is kept
//     on the server, and the token can't be used again.
//  3. "vigil scanner" asks the server for work over HTTPS, scans, and sends
//     back what it found. All connections go from the scanner to the
//     server, so a zone's firewall only needs to let the scanner reach the
//     server's web port.
//
// A scanner only collects: it finds open ports, identifies software, runs
// the safe checks and reads installed packages with the logins a scan
// names. The server matches all of it to vulnerabilities with its own
// database, so scanners need no internet access and keep no results.
//
// The server splits each scan into parts: addresses inside a scanner's
// networks (its zone) go to that scanner; the rest is shared out among
// the scanners without networks and the server itself. Workers take the
// next part when they have room, so faster ones do more.
package fleet

import (
	"encoding/json"
	"time"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// Local is the worker name of the Vigil server itself.
const Local = "local"

// Job is one part of a scan, as a worker runs it.
type Job struct {
	ID      string   `json:"id"` // scan ID + "/" + part ID
	Targets []string `json:"targets"`
	Skip    []string `json:"skip,omitempty"`
	Ports   string   `json:"ports"`
	Gentle  bool     `json:"gentle,omitempty"`
	Passive bool     `json:"passive,omitempty"`
	// Scope is the server's allowlist when the scan started. The worker
	// checks every target against it again before it sends anything.
	Scope Scope `json:"scope"`
	// Credentials names the saved logins the scan signs in with.
	Credentials []string `json:"credentials,omitempty"`
	// Logins holds those logins with their secrets, for a scanner only
	// (the server reads its own vault). It is sent over the scanner's
	// pinned HTTPS connection, kept in memory for the job and never
	// written to disk or logged.
	Logins json.RawMessage `json:"logins,omitempty"`
}

// Scope is an allowlist as the store keeps it.
type Scope struct {
	Networks []string `json:"networks"`
	Domains  []string `json:"domains,omitempty"`
}

// Hello is what a scanner says about itself on every poll.
type Hello struct {
	Version  string   `json:"version"`
	OS       string   `json:"os"`
	Arch     string   `json:"arch"`
	Hostname string   `json:"hostname"`
	Addrs    []string `json:"addrs,omitempty"` // its interface networks, such as 10.1.0.7/24
	Slots    int      `json:"slots"`           // how many jobs it runs at once
	Running  []string `json:"running"`         // the jobs it runs now
}

// PollAnswer is the server's answer to a poll.
type PollAnswer struct {
	Jobs []Job `json:"jobs,omitempty"`
	// Stop lists running jobs to cancel: stopped by someone, or no longer
	// wanted (the server restarted, or gave the part to another worker).
	Stop []string `json:"stop,omitempty"`
	// Name is the scanner's name as set on the server.
	Name string `json:"name,omitempty"`
}

// Progress is sent while a job runs.
type Progress struct {
	Done  int `json:"done"`
	Total int `json:"total"`
}

// Outcome is a finished job.
type Outcome struct {
	Result *model.ScanResult `json:"result,omitempty"`
	Error  string            `json:"error,omitempty"`
	// Stopped is true when the job was cancelled.
	Stopped bool `json:"stopped,omitempty"`
}

// Work is what the server's scan runner offers the fleet.
type Work interface {
	// Assign hands a worker up to free parts it may run, marking them as
	// running on it.
	Assign(worker string, free int) []Job
	// Reconcile is told which jobs a worker says it runs, and answers
	// which of them it should stop. Parts the server thinks run there but
	// the worker no longer has are given back to the queue.
	Reconcile(worker string, running []string) (stop []string)
	// Progress records a running job's progress and says whether to stop.
	Progress(worker, job string, p Progress) (stop bool)
	// Finish takes a job's outcome.
	Finish(worker, job string, o Outcome) error
	// Lost gives back the running parts of a worker that stopped
	// answering, or was removed.
	Lost(worker string)
}

// timing; variables so tests can shorten them.
var (
	// PollWait is how long a poll waits for work before it answers.
	PollWait = 25 * time.Second
	// OfflineAfter is how long a scanner may stay silent before it is
	// shown as offline and its running parts go to other workers.
	OfflineAfter = 90 * time.Second
	// TokenTTL is how long a join token works.
	TokenTTL = 60 * time.Minute
)
