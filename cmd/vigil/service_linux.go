// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	serviceName    = "vigil-scanner"
	serviceUser    = "vigil"
	serviceBinary  = "/usr/local/bin/vigil"
	systemdUnitDir = "/etc/systemd/system"
)

func serviceDataDir() string { return "/var/lib/vigil-scanner" }

func serviceKind() string { return "a systemd service, " + serviceName }

func servicePreflight() error {
	if os.Geteuid() != 0 {
		return errors.New("--service installs a system service: run it with sudo")
	}
	if fi, err := os.Stat("/run/systemd/system"); err != nil || !fi.IsDir() {
		return errors.New("--service needs systemd, and this computer doesn't run it: run \"vigil scanner\" under your own service manager instead (see docs/scanners.md)")
	}
	for _, tool := range []string{"systemctl", "useradd"} {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("--service needs %s, which is not installed", tool)
		}
	}
	return nil
}

// prepareServiceDir makes the data folder readable by root only before
// the scanner's key is written to it.
func prepareServiceDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// unit is the systemd unit. The scanner needs no privileges: Vigil's
// scans are TCP connect scans, so it runs as its own unprivileged account
// with the system read-only.
const unit = `# Made by "vigil join --service".
[Unit]
Description=Vigil scanner
Documentation=https://github.com/jrsamsanchez/vigil/blob/main/docs/scanners.md
Wants=network-online.target
After=network-online.target

[Service]
User={{user}}
Group={{user}}
ExecStart={{bin}} scanner --data {{data}} --jobs {{jobs}}
Restart=always
RestartSec=5
# 3: the server removed this scanner; join it again to use it.
RestartPreventExitStatus=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
ReadWritePaths={{data}}
UMask=0077

[Install]
WantedBy=multi-user.target
`

func installService(dir string, jobs int, out io.Writer) error {
	ctx := context.Background()
	run := func(name string, args ...string) error {
		b, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(b)))
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	if exe != serviceBinary {
		if err := copyFile(exe, serviceBinary, 0o755); err != nil {
			return fmt.Errorf("copying the program to %s: %w", serviceBinary, err)
		}
		fmt.Fprintf(out, "Installed the program as %s.\n", serviceBinary)
	}
	if _, err := user.Lookup(serviceUser); err != nil {
		shell := "/usr/sbin/nologin"
		for _, s := range []string{"/usr/sbin/nologin", "/sbin/nologin", "/bin/false"} {
			if _, err := os.Stat(s); err == nil {
				shell = s
				break
			}
		}
		if err := run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", dir, "--shell", shell, serviceUser); err != nil {
			return err
		}
		fmt.Fprintf(out, "Made the account %s for the service.\n", serviceUser)
	}
	u, err := user.Lookup(serviceUser)
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	err = filepath.Walk(dir, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, uid, gid)
	})
	if err != nil {
		return err
	}
	text := strings.NewReplacer("{{user}}", serviceUser, "{{bin}}", serviceBinary, "{{data}}", dir, "{{jobs}}", strconv.Itoa(jobs)).Replace(unit)
	if err := os.WriteFile(filepath.Join(systemdUnitDir, serviceName+".service"), []byte(text), 0o644); err != nil {
		return err
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := run("systemctl", "enable", serviceName); err != nil {
		return err
	}
	// restart, not start: a computer that joined again picks up its new key.
	if err := run("systemctl", "restart", serviceName); err != nil {
		return err
	}
	fmt.Fprintf(out, "Started the service %s (logs: journalctl -u %s).\n", serviceName, serviceName)
	return nil
}

func copyFile(from, to string, mode os.FileMode) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(to), ".vigil-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), to)
}

func runAsService(string, func(context.Context, io.Writer) error) (bool, error) { return false, nil }
