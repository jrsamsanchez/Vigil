// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package credscan

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/jrsamsanchez/vigil/internal/store"
)

// ErrHostKeyChanged is returned when a host shows another SSH key than
// the one saved for it: it may be another machine posing as the host.
var ErrHostKeyChanged = errors.New("host key changed")

// ErrHostKeyUnknown is returned under the strict policy for a host whose
// key is not in known_hosts.
var ErrHostKeyUnknown = errors.New("host key not in known_hosts")

// HostKeys keeps the SSH host keys Vigil has seen, in OpenSSH's
// known_hosts format (plain host names, one key per line), so the file
// can be read, edited or filled in with ssh-keyscan.
type HostKeys struct {
	path string
	mu   sync.Mutex
}

// NewHostKeys keeps host keys in path, made on first use.
func NewHostKeys(path string) *HostKeys { return &HostKeys{path: path} }

// Path is the known_hosts file.
func (h *HostKeys) Path() string { return h.path }

// load reads the keys for each host ("ip" for port 22, "[ip]:port"
// otherwise). Hashed and marker (@revoked, @cert-authority) lines are
// skipped: Vigil writes neither.
func (h *HostKeys) load() (map[string][]ssh.PublicKey, error) {
	out := map[string][]ssh.PublicKey{}
	b, err := os.ReadFile(h.path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		marker, hosts, key, _, _, err := ssh.ParseKnownHosts(line)
		if err != nil || marker != "" {
			continue
		}
		for _, host := range hosts {
			out[host] = append(out[host], key)
		}
	}
	return out, sc.Err()
}

// Known returns the keys saved for ip:port.
func (h *HostKeys) Known(ip string, port int) ([]ssh.PublicKey, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	all, err := h.load()
	if err != nil {
		return nil, err
	}
	return all[knownhosts.Normalize(net.JoinHostPort(ip, fmt.Sprint(port)))], nil
}

// algorithms lists the host key algorithms to ask for, so a host is asked
// for the kind of key already saved for it (as OpenSSH does), instead of
// showing another kind that would read as a changed key.
func algorithms(keys []ssh.PublicKey) []string {
	var out []string
	for _, k := range keys {
		switch k.Type() {
		case ssh.KeyAlgoRSA:
			out = append(out, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		default:
			out = append(out, k.Type())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// callback checks the key a host shows against the saved ones. Under
// HostKeyTOFU a host seen for the first time has its key saved.
func (h *HostKeys) callback(policy string) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		addr := knownhosts.Normalize(remote.String())
		h.mu.Lock()
		defer h.mu.Unlock()
		all, err := h.load()
		if err != nil {
			return fmt.Errorf("reading %s: %w", h.path, err)
		}
		saved := all[addr]
		for _, k := range saved {
			if bytes.Equal(k.Marshal(), key.Marshal()) {
				return nil
			}
		}
		if len(saved) > 0 {
			return fmt.Errorf("%w: %s now shows %s key %s, not the one saved in %s. It may be another machine posing as the host. "+
				"If the host was reinstalled or its key was replaced on purpose, remove its line from that file and scan again",
				ErrHostKeyChanged, addr, key.Type(), ssh.FingerprintSHA256(key), h.path)
		}
		if policy == HostKeyStrict {
			return fmt.Errorf("%w: %s (%s key %s); add it to %s (for example with ssh-keyscan) or use trust on first use",
				ErrHostKeyUnknown, addr, key.Type(), ssh.FingerprintSHA256(key), h.path)
		}
		b, err := os.ReadFile(h.path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if len(b) > 0 && b[len(b)-1] != '\n' {
			b = append(b, '\n')
		}
		b = append(b, knownhosts.Line([]string{addr}, key)...)
		b = append(b, '\n')
		if err := store.WriteFile(h.path, b); err != nil {
			return fmt.Errorf("saving the host key: %w", err)
		}
		return nil
	}
}
