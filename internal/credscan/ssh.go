// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package credscan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jrsamsanchez/vigil/internal/model"
)

// command is one of the fixed, read-only commands Vigil runs over SSH.
// Nothing a user, a host or a scan supplies is ever put into one.
type command string

// The only commands Vigil runs over SSH. Each one only reads.
const (
	cmdUnameS    command = "uname -s"
	cmdUnameR    command = "uname -r"
	cmdUnameM    command = "uname -m"
	cmdOSRelease command = "cat /etc/os-release"
	cmdDpkg      command = `dpkg-query -W -f='${Package}\t${Source}\t${Version}\t${Architecture}\t${Status}\n'`
	cmdRPM       command = `rpm -qa --qf '%{NAME}\t%{SOURCERPM}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n'`
	cmdApk       command = "cat /lib/apk/db/installed"
	cmdSwVers    command = "sw_vers"
	// Homebrew is often not on the PATH of a non-interactive session, so
	// its usual places are tried too.
	cmdBrew          command = "brew list --versions"
	cmdBrewArm       command = "/opt/homebrew/bin/brew list --versions"
	cmdBrewIntel     command = "/usr/local/bin/brew list --versions"
	cmdOSReleaseUsr  command = "cat /usr/lib/os-release"
	maxSmallOutput           = 1 << 20
	maxPackageOutput         = 32 << 20
	shortTimeout             = 30 * time.Second
	packageTimeout           = 3 * time.Minute
	dialTimeout              = 15 * time.Second
)

// Commands lists every command Vigil may run over SSH, for the docs and
// for tests.
var Commands = []string{string(cmdUnameS), string(cmdUnameR), string(cmdUnameM), string(cmdOSRelease),
	string(cmdOSReleaseUsr), string(cmdDpkg), string(cmdRPM), string(cmdApk), string(cmdSwVers),
	string(cmdBrew), string(cmdBrewArm), string(cmdBrewIntel)}

// Collect signs in to ip:port with c and reads the host's inventory: SSH
// logins over SSH, WinRM logins over WinRM (HTTPS). hostKeys keeps the SSH
// host keys (Vault.HostKeys).
func Collect(ctx context.Context, ip string, port int, c Credential, hostKeys *HostKeys) (*model.Inventory, error) {
	return collect(ctx, ip, ip, port, c, hostKeys)
}

// collect is Collect with the host's name too, which a WinRM certificate
// is checked against when it is a DNS name.
func collect(ctx context.Context, host, ip string, port int, c Credential, hostKeys *HostKeys) (*model.Inventory, error) {
	if net.ParseIP(ip) == nil {
		return nil, fmt.Errorf("%q is not an IP address", ip)
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("port %d is out of range", port)
	}
	var inv *model.Inventory
	var err error
	switch c.Kind {
	case KindSSH:
		inv, err = collectSSH(ctx, ip, port, c, hostKeys)
	case KindWinRM:
		inv, err = collectWinRM(ctx, host, ip, port, c)
	default:
		return nil, fmt.Errorf("login %s has an unknown kind %q", c.Name, c.Kind)
	}
	if err != nil {
		return nil, err
	}
	inv.Host = host
	inv.IP = ip
	inv.Collected = time.Now().UTC()
	inv.Method = c.Kind
	return inv, nil
}

func sshAuth(c Credential) ([]ssh.AuthMethod, error) {
	switch c.Auth {
	case AuthKey:
		var signer ssh.Signer
		var err error
		if c.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(c.PrivateKey), []byte(c.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(c.PrivateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("the private key of %s cannot be read; enter it again", c.Name)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	case AuthPassword:
		pw := c.Password
		return []ssh.AuthMethod{
			ssh.Password(pw),
			// Hosts that allow passwords only through PAM ask for one as
			// a keyboard-interactive prompt: answer the hidden prompts.
			ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
				if len(questions) > 1 {
					return nil, errors.New("the host asks more than a password")
				}
				out := make([]string, len(questions))
				for i := range questions {
					if echos[i] {
						return nil, errors.New("the host asks more than a password")
					}
					out[i] = pw
				}
				return out, nil
			}),
		}, nil
	}
	return nil, fmt.Errorf("login %s signs in with %q, which SSH cannot use", c.Name, c.Auth)
}

func dialSSH(ctx context.Context, ip string, port int, c Credential, hostKeys *HostKeys) (*ssh.Client, error) {
	if hostKeys == nil {
		return nil, errors.New("no host key store: Vigil never signs in to an SSH host without checking its key")
	}
	auth, err := sshAuth(c)
	if err != nil {
		return nil, err
	}
	policy := c.HostKeyPolicy
	if policy == "" {
		policy = HostKeyTOFU
	}
	known, err := hostKeys.Known(ip, port)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User:              c.Username,
		Auth:              auth,
		HostKeyCallback:   hostKeys.callback(policy),
		HostKeyAlgorithms: algorithms(known),
		Timeout:           dialTimeout,
		ClientVersion:     "SSH-2.0-Vigil",
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	// The handshake and sign-in must finish in time, even if the host
	// stalls on purpose.
	deadline := time.Now().Add(dialTimeout + 15*time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	cc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(cc, chans, reqs), nil
}

// errTooMuch is returned when a command writes more than it may.
var errTooMuch = errors.New("the output is larger than Vigil reads")

// capWriter keeps at most max bytes and fails past that, which stops the
// session from reading more.
type capWriter struct {
	buf    bytes.Buffer
	max    int
	full   bool
	onFull func()
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.full || w.buf.Len()+len(p) > w.max {
		if !w.full && w.onFull != nil {
			w.onFull()
		}
		w.full = true
		return 0, errTooMuch
	}
	return w.buf.Write(p)
}

// sshRunner runs fixed commands, one session each.
type sshRunner struct{ client *ssh.Client }

// run runs cmd and returns its standard output; an error says it failed
// (exit status, timeout or too much output).
func (r sshRunner) run(ctx context.Context, cmd command, maxOut int, timeout time.Duration) ([]byte, error) {
	sess, err := r.client.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	// Past the cap, the session is closed, so the host stops sending.
	stop := func() { sess.Close() }
	out := &capWriter{max: maxOut, onFull: stop}
	sess.Stdout = out
	sess.Stderr = &capWriter{max: 64 << 10, onFull: stop}
	done := make(chan error, 1)
	go func() { done <- sess.Run(string(cmd)) }()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case err = <-done:
	case <-t.C:
		_ = sess.Signal(ssh.SIGKILL)
		sess.Close()
		return nil, fmt.Errorf("%s took longer than %s", cmd, timeout)
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		sess.Close()
		return nil, ctx.Err()
	}
	if out.full {
		return nil, fmt.Errorf("%s: %w (%d bytes)", cmd, errTooMuch, maxOut)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cmd, err)
	}
	return out.buf.Bytes(), nil
}

func collectSSH(ctx context.Context, ip string, port int, c Credential, hostKeys *HostKeys) (*model.Inventory, error) {
	client, err := dialSSH(ctx, ip, port, c, hostKeys)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return inventorySSH(ctx, sshRunner{client})
}

// runner is what inventorySSH needs; tests may fake it.
type runner interface {
	run(ctx context.Context, cmd command, maxOut int, timeout time.Duration) ([]byte, error)
}

func one(b []byte) string { return clean(string(bytes.TrimSpace(b))) }

// inventorySSH reads the OS and packages of a Unix host.
func inventorySSH(ctx context.Context, r runner) (*model.Inventory, error) {
	b, err := r.run(ctx, cmdUnameS, maxSmallOutput, shortTimeout)
	if err != nil {
		return nil, fmt.Errorf("signed in, but %w", err)
	}
	inv := &model.Inventory{}
	kernelName := one(b)
	if b, err := r.run(ctx, cmdUnameR, maxSmallOutput, shortTimeout); err == nil {
		inv.Kernel = one(b)
	}
	if b, err := r.run(ctx, cmdUnameM, maxSmallOutput, shortTimeout); err == nil {
		inv.Arch = one(b)
	}
	switch kernelName {
	case "Linux":
		inv.OS = "linux"
		return inv, linuxPackages(ctx, r, inv)
	case "Darwin":
		inv.OS = "darwin"
		return inv, macPackages(ctx, r, inv)
	}
	return nil, fmt.Errorf("signed in, but %q systems are not supported yet (Linux and macOS are)", kernelName)
}

func linuxPackages(ctx context.Context, r runner, inv *model.Inventory) error {
	b, err := r.run(ctx, cmdOSRelease, maxSmallOutput, shortTimeout)
	if err != nil {
		if b, err = r.run(ctx, cmdOSReleaseUsr, maxSmallOutput, shortTimeout); err != nil {
			return errors.New("signed in, but the host has no /etc/os-release, so its distribution is unknown")
		}
	}
	osr := parseOSRelease(b)
	inv.DistroID = strings.ToLower(osr["ID"])
	inv.VersionID = osr["VERSION_ID"]
	inv.Codename = osr["VERSION_CODENAME"]
	if inv.Codename == "" {
		inv.Codename = osr["UBUNTU_CODENAME"]
	}
	inv.PrettyName = osr["PRETTY_NAME"]
	family := map[string]bool{inv.DistroID: true}
	for _, l := range strings.Fields(strings.ToLower(osr["ID_LIKE"])) {
		family[l] = true
	}
	var cmd command
	var parse func([]byte) []model.Package
	switch {
	case family["debian"] || family["ubuntu"]:
		cmd, parse = cmdDpkg, parseDpkg
	case family["rhel"] || family["fedora"] || family["centos"] || family["suse"] || family["opensuse"] || family["amzn"]:
		cmd, parse = cmdRPM, parseRPM
	case family["alpine"]:
		cmd, parse = cmdApk, parseApk
	default:
		return fmt.Errorf("signed in, but %s is not a distribution Vigil reads packages on yet", or(inv.PrettyName, inv.DistroID))
	}
	b, err = r.run(ctx, cmd, maxPackageOutput, packageTimeout)
	if err != nil {
		return fmt.Errorf("signed in, but listing the packages failed: %w", err)
	}
	inv.Packages = parse(b)
	if len(inv.Packages) == 0 {
		return errors.New("signed in, but the package list was empty")
	}
	return nil
}

func macPackages(ctx context.Context, r runner, inv *model.Inventory) error {
	b, err := r.run(ctx, cmdSwVers, maxSmallOutput, shortTimeout)
	if err != nil {
		return fmt.Errorf("signed in, but %w", err)
	}
	name, version, build := parseSwVers(b)
	inv.DistroID, inv.VersionID = "macos", version
	inv.PrettyName = strings.TrimSpace(or(name, "macOS") + " " + version)
	if build != "" {
		inv.PrettyName += " (" + build + ")"
	}
	// Homebrew is optional: a Mac without it has no packages to list.
	for _, cmd := range []command{cmdBrew, cmdBrewArm, cmdBrewIntel} {
		if b, err := r.run(ctx, cmd, maxPackageOutput, packageTimeout); err == nil {
			inv.Packages = parseBrew(b)
			break
		}
	}
	return nil
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
