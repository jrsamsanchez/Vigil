// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
)

func serviceDataDir() string { return filepath.Join(os.TempDir(), "vigil-scanner") }

func serviceKind() string { return "Linux and Windows only" }

func servicePreflight() error {
	return errors.New("--service installs a service on Linux (systemd) and Windows only: here, run \"vigil join\" without it, then \"vigil scanner\" under your own service manager")
}

func prepareServiceDir(string) error { return servicePreflight() }

func installService(string, int, io.Writer) error { return servicePreflight() }

func runAsService(string, func(context.Context, io.Writer) error) (bool, error) { return false, nil }
