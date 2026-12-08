// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package credscan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/jrsamsanchez/vigil/internal/model"
)

func fixture(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fakeSSH is an SSH server that answers the exact commands Vigil runs
// with fixture outputs, and records every command it is asked to run.
type fakeSSH struct {
	t        testing.TB
	addr     string
	port     int
	hostKey  ssh.Signer
	answers  map[string]string // command -> stdout; missing means exit 127
	mu       sync.Mutex
	ran      []string
	unknown  []string
	sessions int
}

func newFakeSSH(t testing.TB, clientKey ssh.PublicKey, password string, answers map[string]string) *fakeSSH {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := ssh.NewSignerFromKey(priv)
	return startFakeSSH(t, hk, clientKey, password, answers)
}

func startFakeSSH(t testing.TB, hostKey ssh.Signer, clientKey ssh.PublicKey, password string, answers map[string]string) *fakeSSH {
	t.Helper()
	f := &fakeSSH{t: t, hostKey: hostKey, answers: answers}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if clientKey != nil && bytes.Equal(k.Marshal(), clientKey.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("no")
		},
		PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if password != "" && string(p) == password {
				return nil, nil
			}
			return nil, errors.New("no")
		},
	}
	cfg.AddHostKey(hostKey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f.addr = ln.Addr().String()
	f.port = ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c, cfg)
		}
	}()
	return f
}

func (f *fakeSSH) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		f.sessions++
		f.mu.Unlock()
		go func() {
			defer ch.Close()
			for r := range creqs {
				if r.Type != "exec" {
					// Vigil asks for no pty, shell, env or forwarding.
					f.mu.Lock()
					f.unknown = append(f.unknown, "request:"+r.Type)
					f.mu.Unlock()
					_ = r.Reply(false, nil)
					continue
				}
				var p struct{ Cmd string }
				_ = ssh.Unmarshal(r.Payload, &p)
				_ = r.Reply(true, nil)
				f.mu.Lock()
				f.ran = append(f.ran, p.Cmd)
				if !slices.Contains(Commands, p.Cmd) {
					f.unknown = append(f.unknown, p.Cmd)
				}
				f.mu.Unlock()
				status := uint32(0)
				if out, ok := f.answers[p.Cmd]; ok {
					_, _ = ch.Write([]byte(out))
				} else {
					_, _ = ch.Stderr().Write([]byte("sh: not found\n"))
					status = 127
				}
				b := make([]byte, 4)
				binary.BigEndian.PutUint32(b, status)
				_, _ = ch.SendRequest("exit-status", false, b)
				return
			}
		}()
	}
}

func (f *fakeSSH) check() []string {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.unknown) > 0 {
		f.t.Errorf("Vigil ran commands outside its list: %q", f.unknown)
	}
	if f.sessions != len(f.ran) {
		f.t.Errorf("%d sessions for %d commands; want one session per command", f.sessions, len(f.ran))
	}
	return slices.Clone(f.ran)
}

func linuxAnswers(t testing.TB, osRelease, pkgCmd, pkgs string) map[string]string {
	return map[string]string{
		"uname -s": "Linux\n", "uname -r": "5.15.0-105-generic\n", "uname -m": "x86_64\n",
		"cat /etc/os-release": fixture(t, osRelease), pkgCmd: fixture(t, pkgs),
	}
}

func sshLogin(t testing.TB, port int) (Credential, ssh.Signer) {
	key, signer := testKey(t, "")
	return Credential{ID: "abcdefgh", Name: "Linux", Kind: KindSSH, Username: "vigil-scan", Auth: AuthKey,
		Port: port, PrivateKey: key, HostKeyPolicy: HostKeyTOFU}, signer
}

func TestCollectSSHDistros(t *testing.T) {
	cases := []struct {
		name    string
		answers func(testing.TB) map[string]string
		check   func(*testing.T, *model.Inventory)
	}{
		{"ubuntu", func(t testing.TB) map[string]string {
			return linuxAnswers(t, "ubuntu-os-release", string(cmdDpkg), "ubuntu-dpkg.txt")
		}, func(t *testing.T, inv *model.Inventory) {
			if inv.DistroID != "ubuntu" || inv.VersionID != "22.04" || inv.Codename != "jammy" || inv.Kernel != "5.15.0-105-generic" || inv.Arch != "x86_64" {
				t.Errorf("os = %+v", inv)
			}
			want := []model.Package{
				{Name: "openssh-client", Source: "openssh", Version: "1:8.9p1-3ubuntu0.10", Arch: "amd64", Format: "deb"},
				{Name: "openssh-server", Source: "openssh", Version: "1:8.9p1-3ubuntu0.10", Arch: "amd64", Format: "deb"},
				{Name: "libssl3", Source: "openssl", Version: "3.0.2-0ubuntu1.15", Arch: "amd64", Format: "deb"},
				{Name: "bash", Version: "5.1-6ubuntu1.1", Arch: "amd64", Format: "deb"},
				{Name: "libc6", Source: "glibc", Version: "2.35-0ubuntu3.6", Arch: "amd64", Format: "deb"},
			}
			if !slices.Equal(inv.Packages, want) {
				t.Errorf("packages = %+v", inv.Packages)
			}
		}},
		{"rocky", func(t testing.TB) map[string]string {
			return linuxAnswers(t, "rocky-os-release", string(cmdRPM), "rocky-rpm.txt")
		}, func(t *testing.T, inv *model.Inventory) {
			want := []model.Package{
				{Name: "openssh-server", Source: "openssh", Version: "8.7p1-38.el9", Arch: "x86_64", Format: "rpm"},
				{Name: "openssl-libs", Source: "openssl", Version: "1:3.0.7-27.el9", Arch: "x86_64", Format: "rpm"},
				{Name: "kernel-core", Source: "kernel", Version: "5.14.0-427.13.1.el9_4", Arch: "x86_64", Format: "rpm"},
				{Name: "tzdata", Version: "2024a-1.el9", Arch: "noarch", Format: "rpm"},
			}
			if inv.DistroID != "rocky" || inv.VersionID != "9.4" || !slices.Equal(inv.Packages, want) {
				t.Errorf("inventory = %+v", inv)
			}
		}},
		{"alpine", func(t testing.TB) map[string]string {
			return linuxAnswers(t, "alpine-os-release", string(cmdApk), "alpine-installed")
		}, func(t *testing.T, inv *model.Inventory) {
			want := []model.Package{
				{Name: "musl", Version: "1.2.4_git20230717-r4", Arch: "x86_64", Format: "apk"},
				{Name: "libcrypto3", Source: "openssl", Version: "3.1.4-r5", Arch: "x86_64", Format: "apk"},
				{Name: "busybox", Version: "1.36.1-r15", Arch: "x86_64", Format: "apk"},
			}
			if inv.DistroID != "alpine" || inv.VersionID != "3.19.1" || !slices.Equal(inv.Packages, want) {
				t.Errorf("inventory = %+v", inv)
			}
		}},
		{"macos", func(t testing.TB) map[string]string {
			// brew is not on the PATH; the Apple silicon place has it.
			return map[string]string{"uname -s": "Darwin\n", "uname -r": "23.5.0\n", "uname -m": "arm64\n",
				"sw_vers": fixture(t, "macos-sw_vers"), string(cmdBrewArm): fixture(t, "macos-brew.txt")}
		}, func(t *testing.T, inv *model.Inventory) {
			want := []model.Package{
				{Name: "openssl@3", Version: "3.3.1", Format: "brew"},
				{Name: "curl", Version: "8.7.1", Format: "brew"},
				{Name: "curl", Version: "8.8.0", Format: "brew"},
				{Name: "git", Version: "2.45.2", Format: "brew"},
			}
			if inv.OS != "darwin" || inv.DistroID != "macos" || inv.VersionID != "14.5" || !slices.Equal(inv.Packages, want) {
				t.Errorf("inventory = %+v", inv)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, signer := sshLogin(t, 0)
			f := newFakeSSH(t, signer.PublicKey(), "", tc.answers(t))
			c.Port = f.port
			hk := NewHostKeys(filepath.Join(t.TempDir(), "known_hosts"))
			inv, err := Collect(context.Background(), "127.0.0.1", f.port, c, hk)
			if err != nil {
				t.Fatal(err)
			}
			if inv.IP != "127.0.0.1" || inv.Method != KindSSH || inv.Collected.IsZero() {
				t.Errorf("inventory header = %+v", inv)
			}
			tc.check(t, inv)
			ran := f.check()
			t.Logf("ran %q", ran)
		})
	}
}

func TestCollectSSHPassword(t *testing.T) {
	f := newFakeSSH(t, nil, testPassword, linuxAnswers(t, "ubuntu-os-release", string(cmdDpkg), "ubuntu-dpkg.txt"))
	c := Credential{Name: "pw", Kind: KindSSH, Username: "u", Auth: AuthPassword, Password: testPassword, Port: f.port}
	hk := NewHostKeys(filepath.Join(t.TempDir(), "known_hosts"))
	if _, err := Collect(context.Background(), "127.0.0.1", f.port, c, hk); err != nil {
		t.Fatal(err)
	}
	c.Password = "wrong"
	_, err := Collect(context.Background(), "127.0.0.1", f.port, c, hk)
	if err == nil || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("wrong password: %v", err)
	}
	f.check()
}

func TestHostKeyTOFU(t *testing.T) {
	c, signer := sshLogin(t, 0)
	answers := linuxAnswers(t, "ubuntu-os-release", string(cmdDpkg), "ubuntu-dpkg.txt")
	f := newFakeSSH(t, signer.PublicKey(), "", answers)
	c.Port = f.port
	path := filepath.Join(t.TempDir(), "known_hosts")
	hk := NewHostKeys(path)

	// Strict: an unknown host is refused, and nothing runs.
	strict := c
	strict.HostKeyPolicy = HostKeyStrict
	if _, err := Collect(context.Background(), "127.0.0.1", f.port, strict, hk); !errors.Is(err, ErrHostKeyUnknown) {
		t.Fatalf("strict, unknown host: %v", err)
	}
	if ran := f.check(); len(ran) != 0 {
		t.Fatalf("ran %q on a refused host", ran)
	}

	// First use saves the key; the second use matches it.
	if _, err := Collect(context.Background(), "127.0.0.1", f.port, c, hk); err != nil {
		t.Fatal(err)
	}
	keys, err := hk.Known("127.0.0.1", f.port)
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Marshal(), f.hostKey.PublicKey().Marshal()) {
		t.Fatalf("saved keys = %v %v", keys, err)
	}
	if _, err := Collect(context.Background(), "127.0.0.1", f.port, strict, hk); err != nil {
		t.Fatalf("strict, known host: %v", err)
	}

	// Another server on the same address with another key is refused.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(priv)
	f2 := startFakeSSH(t, other, signer.PublicKey(), "", answers)
	// Pretend f2 is the same host: save f's key under f2's port.
	b, _ := os.ReadFile(path)
	line := knownhosts.Line([]string{knownhosts.Normalize(net.JoinHostPort("127.0.0.1", strconv.Itoa(f2.port)))}, f.hostKey.PublicKey())
	if err := os.WriteFile(path, []byte(string(b)+line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.Port = f2.port
	_, err = Collect(context.Background(), "127.0.0.1", f2.port, c, hk)
	if !errors.Is(err, ErrHostKeyChanged) || !strings.Contains(err.Error(), "SHA256:") {
		t.Fatalf("changed key: %v", err)
	}
	if ran := f2.check(); len(ran) != 0 {
		t.Fatalf("ran %q on a host whose key changed", ran)
	}
	if after, _ := os.ReadFile(path); strings.Count(string(after), "\n") != 2 {
		t.Fatalf("known_hosts changed after a refused key:\n%s", after)
	}
}

func TestSSHOutputCap(t *testing.T) {
	r := fakeRunner{out: map[command]string{cmdUnameS: "Linux", cmdOSRelease: fixture(t, "ubuntu-os-release")},
		fail: map[command]error{cmdDpkg: errTooMuch}}
	if _, err := inventorySSH(context.Background(), r); err == nil || !errors.Is(err, errTooMuch) {
		t.Fatalf("too much output: %v", err)
	}
	w := &capWriter{max: 10}
	called := 0
	w.onFull = func() { called++ }
	if _, err := w.Write(make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(make([]byte, 8)); !errors.Is(err, errTooMuch) || called != 1 || !w.full {
		t.Fatalf("cap: %v %d", err, called)
	}
}

type fakeRunner struct {
	out  map[command]string
	fail map[command]error
}

func (f fakeRunner) run(_ context.Context, cmd command, _ int, _ time.Duration) ([]byte, error) {
	if err := f.fail[cmd]; err != nil {
		return nil, err
	}
	if s, ok := f.out[cmd]; ok {
		return []byte(s), nil
	}
	return nil, errors.New("exit 127")
}

func TestUnsupported(t *testing.T) {
	r := fakeRunner{out: map[command]string{cmdUnameS: "FreeBSD"}}
	if _, err := inventorySSH(context.Background(), r); err == nil {
		t.Fatal("FreeBSD accepted")
	}
	r = fakeRunner{out: map[command]string{cmdUnameS: "Linux", cmdOSRelease: "ID=gentoo\n"}}
	if _, err := inventorySSH(context.Background(), r); err == nil {
		t.Fatal("gentoo accepted")
	}
}
