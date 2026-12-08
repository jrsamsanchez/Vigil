// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package credscan

import (
	"encoding/json"
	"fmt"
)

// Logins is where a credentialed scan gets its logins: the server's
// vault, or, on a scanner, the logins its server sent with the job.
type Logins interface {
	Get(id string) (Credential, error)
	HostKeys() *HostKeys
}

// wireLogin is a login with its secrets, as a server sends it to one of
// its scanners for one job. Credential leaves its secrets out of JSON on
// purpose; this type exists only for that one hop, which the scanner's
// pinned HTTPS connection protects.
type wireLogin struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Kind               string `json:"kind"`
	Username           string `json:"username"`
	Auth               string `json:"auth"`
	Port               int    `json:"port"`
	PrivateKey         string `json:"private_key,omitempty"`
	Passphrase         string `json:"passphrase,omitempty"`
	HostKeyPolicy      string `json:"host_key_policy,omitempty"`
	Password           string `json:"password,omitempty"`
	CAPEM              string `json:"ca_pem,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
}

// SealForScanner returns the logins ids, with their secrets, for a job a
// scanner runs. A login that can't be read is left out: the scanner then
// warns that it can't use it.
func SealForScanner(v Logins, ids []string) (json.RawMessage, error) {
	var out []wireLogin
	var firstErr error
	for _, id := range ids {
		c, err := v.Get(id)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("login %s: %w", id, err)
			}
			continue
		}
		out = append(out, wireLogin{ID: c.ID, Name: c.Name, Kind: c.Kind, Username: c.Username, Auth: c.Auth, Port: c.Port,
			PrivateKey: c.PrivateKey, Passphrase: c.Passphrase, HostKeyPolicy: c.HostKeyPolicy, Password: c.Password,
			CAPEM: c.CAPEM, InsecureSkipVerify: c.InsecureSkipVerify})
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return b, firstErr
}

// JobLogins are the logins a scanner received with a job. They live in
// memory for the job only. Host keys are the scanner's own known_hosts.
type JobLogins struct {
	logins map[string]Credential
	hosts  *HostKeys
}

// OpenJobLogins reads the logins a server sent.
func OpenJobLogins(raw json.RawMessage, hosts *HostKeys) (*JobLogins, error) {
	j := &JobLogins{logins: map[string]Credential{}, hosts: hosts}
	if len(raw) == 0 {
		return j, nil
	}
	var in []wireLogin
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("the logins sent with the scan could not be read: %w", err)
	}
	for _, w := range in {
		j.logins[w.ID] = Credential{ID: w.ID, Name: w.Name, Kind: w.Kind, Username: w.Username, Auth: w.Auth, Port: w.Port,
			PrivateKey: w.PrivateKey, Passphrase: w.Passphrase, HostKeyPolicy: w.HostKeyPolicy, Password: w.Password,
			CAPEM: w.CAPEM, InsecureSkipVerify: w.InsecureSkipVerify}
	}
	return j, nil
}

// Get returns a login the server sent.
func (j *JobLogins) Get(id string) (Credential, error) {
	c, ok := j.logins[id]
	if !ok {
		return Credential{}, ErrNotFound
	}
	return c, nil
}

// HostKeys is the scanner's known_hosts.
func (j *JobLogins) HostKeys() *HostKeys { return j.hosts }
