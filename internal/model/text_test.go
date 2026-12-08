// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"strings"
	"testing"
)

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"OpenSSH 9.6":         "OpenSSH 9.6",
		"7.2\x1b]0;pwned\x07": "7.2 ]0;pwned ",
		"a\r\nb\tc":           "a  b c",
		"x‮gnp.exe":           "x gnp.exe",
		"café \u0085next":     "café  next",
	} {
		if got := Printable(in); got != want {
			t.Errorf("Printable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSafeVersion(t *testing.T) {
	for in, want := range map[string]string{
		"7.2.4":                  "7.2.4",
		"9.6p1":                  "9.6p1",
		"1:2.3-4ubuntu1~22.04":   "1:2.3-4ubuntu1~22.04",
		"7.2\x1b[2J":             "",
		"for_Windows_9.5":        "",
		"":                       "",
		"1.0 <script>":           "",
		strings.Repeat("9", 100): strings.Repeat("9", MaxVersionLen),
	} {
		if got := SafeVersion(in); got != want {
			t.Errorf("SafeVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzPrintable(f *testing.F) {
	f.Add("a\x1b[31mb")
	f.Fuzz(func(t *testing.T, s string) {
		for _, r := range Printable(s) {
			if unsafeRune(r) {
				t.Fatalf("%q kept %U", s, r)
			}
		}
	})
}
