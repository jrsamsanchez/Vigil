// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

// Package web holds Vigil's web interface: plain HTML, CSS and JavaScript
// with no build step, embedded in the binary.
package web

import "embed"

// Static is the contents of the static folder.
//
//go:embed static
var Static embed.FS
