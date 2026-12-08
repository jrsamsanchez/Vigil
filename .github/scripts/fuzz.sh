#!/bin/sh
# Copyright 2026 The Vigil authors
# SPDX-License-Identifier: Apache-2.0
#
# Runs every Go fuzz test for FUZZTIME (default 10s) each.
set -eu
FUZZTIME=${FUZZTIME:-10s}
for pkg in $(go list ./...); do
  for f in $(go test -list '^Fuzz' "$pkg" | grep '^Fuzz' || true); do
    echo "== $pkg $f"
    go test -run='^$' -fuzz="^$f\$" -fuzztime="$FUZZTIME" "$pkg"
  done
done
