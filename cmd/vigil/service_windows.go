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
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jrsamsanchez/vigil/internal/fleet"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName    = "VigilScanner"
	serviceAccount = `NT AUTHORITY\LocalService`
)

func programFiles() string {
	if p := os.Getenv("ProgramFiles"); p != "" {
		return p
	}
	return `C:\Program Files`
}

func programData() string {
	if p := os.Getenv("ProgramData"); p != "" {
		return p
	}
	return `C:\ProgramData`
}

func serviceDataDir() string { return filepath.Join(programData(), "Vigil", "scanner") }

func serviceKind() string { return "a Windows service, " + serviceName }

func servicePreflight() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("--service installs a Windows service: run it in PowerShell opened with Run as administrator")
	}
	return nil
}

// prepareServiceDir makes the data folder and limits it, before the
// scanner's key is written to it, to SYSTEM, Administrators and the
// service's account (LocalService). ProgramData lets every user read by
// default.
func prepareServiceDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := exec.Command("icacls", dir, "/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-19:(OI)(CI)M").CombinedOutput()
	if err != nil {
		return fmt.Errorf("limiting who may read %s: %v: %s", dir, err, strings.TrimSpace(string(b)))
	}
	return nil
}

func installService(dir string, jobs int, out io.Writer) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	target := filepath.Join(programFiles(), "Vigil", "vigil.exe")
	if !strings.EqualFold(filepath.Clean(exe), target) {
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := stopService(); err != nil {
			return err
		}
		if err := copyFile(exe, target); err != nil {
			return fmt.Errorf("copying the program to %s: %w", target, err)
		}
		fmt.Fprintf(out, "Installed the program as %s.\n", target)
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	args := []string{"scanner", "--data", dir, "--jobs", strconv.Itoa(jobs)}
	cfg := mgr.Config{DisplayName: "Vigil scanner", Description: "Scans its network zone for the Vigil server it joined.",
		StartType: mgr.StartAutomatic, DelayedAutoStart: true, ServiceStartName: serviceAccount}
	s, err := m.OpenService(serviceName)
	if err == nil {
		cfg.BinaryPathName = windows.EscapeArg(target) + " " + strings.Join(escapeAll(args), " ")
		if err := s.UpdateConfig(cfg); err != nil {
			s.Close()
			return err
		}
	} else {
		s, err = m.CreateService(serviceName, target, cfg, args...)
		if err != nil {
			return err
		}
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 24*60*60)
	if err := stopService(); err != nil {
		return err
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("starting the service: %w", err)
	}
	fmt.Fprintf(out, "Started the service %s (its log: %s).\n", serviceName, filepath.Join(dir, "scanner.log"))
	return nil
}

func escapeAll(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = windows.EscapeArg(a)
	}
	return out
}

// stopService stops the service if it runs, and waits for it.
func stopService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return nil // not installed
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil || st.State == svc.Stopped {
		return nil
	}
	if _, err := s.Control(svc.Stop); err != nil {
		return fmt.Errorf("stopping the running service: %w", err)
	}
	for i := 0; i < 60; i++ {
		time.Sleep(500 * time.Millisecond)
		if st, err := s.Query(); err == nil && st.State == svc.Stopped {
			return nil
		}
	}
	return errors.New("the running service did not stop within 30 seconds")
}

func copyFile(from, to string) error {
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
	return os.Rename(tmp.Name(), to)
}

// runAsService runs the scanner under the Windows service manager when
// it started it. The log goes to scanner.log in the data folder.
func runAsService(dir string, run func(context.Context, io.Writer) error) (bool, error) {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false, nil
	}
	logPath := filepath.Join(dir, "scanner.log")
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > 10<<20 {
		_ = os.Rename(logPath, logPath+".1")
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return true, err
	}
	defer f.Close()
	h := &service{run: func(ctx context.Context) error { return run(ctx, f) }}
	return true, svc.Run(serviceName, h)
}

type service struct {
	run func(context.Context) error
}

func (s *service) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil && !fleet.IsRemoved(err) {
				// Recovery actions restart it.
				return true, 1
			}
			// Stopped, or removed by its server: stay stopped.
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}
