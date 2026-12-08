// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package credscan

import "testing"

// Regression (fuzz): "0:0:" kept an epoch after trimming the first.
func TestRPMVersion(t *testing.T) {
	for in, want := range map[string]string{
		"0:8.7p1-38.el9": "8.7p1-38.el9",
		"00:1.0-1":       "1.0-1",
		"2:8.7p1-38.el9": "2:8.7p1-38.el9",
		"0:0:":           "",
		"0:0:1.0-1":      "",
		"0:":             "",
		":1.0":           "",
		"x:1.0":          "",
		"1.0-1":          "",
		"0:(none)":       "",
	} {
		got, ok := rpmVersion(in)
		if got != want || ok != (want != "") {
			t.Errorf("rpmVersion(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}
