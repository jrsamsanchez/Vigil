// Copyright 2026 The Vigil authors
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"strings"
	"unicode"
)

// Printable replaces control characters (escape sequences, newlines, tabs,
// C1 controls) and bidirectional overrides with a space, so text a scanned
// host sent cannot rewrite a terminal, a report table or a SIEM event.
func Printable(s string) string {
	ok := true
	for _, r := range s {
		if unsafeRune(r) {
			ok = false
			break
		}
	}
	if ok {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unsafeRune(r) {
			return ' '
		}
		return r
	}, s)
}

func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || r == unicode.ReplacementChar ||
		(r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

// MaxVersionLen bounds a software version read from a host.
const MaxVersionLen = 64

// SafeVersion returns v if it looks like a software version (it starts
// with a digit and holds only letters, digits and . _ + ~ - :), cut to
// MaxVersionLen, and "" otherwise. Versions come from what remote hosts
// say about themselves, so they are untrusted.
func SafeVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || v[0] < '0' || v[0] > '9' {
		return ""
	}
	if len(v) > MaxVersionLen {
		v = v[:MaxVersionLen]
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c == '.', c == '_', c == '+', c == '~', c == '-', c == ':':
		default:
			return ""
		}
	}
	return v
}
