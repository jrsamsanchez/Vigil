#!/bin/sh
# Copyright 2026 The Vigil authors
# SPDX-License-Identifier: Apache-2.0
#
# Refreshes the Recog fingerprints in internal/fingerprint/recog from
# https://github.com/rapid7/recog (BSD 2-Clause). Pass a commit to pin it,
# or nothing for the latest. Then run go test ./internal/fingerprint/: a
# fingerprint whose examples stop matching after translation to Go is left
# out, and the test fails if too many are.
set -eu
REF=${1:-main}
DIR=internal/fingerprint/recog
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
git clone -q https://github.com/rapid7/recog "$TMP/recog"
git -C "$TMP/recog" checkout -q "$REF"
for f in "$DIR"/*.xml; do
  cp "$TMP/recog/xml/$(basename "$f")" "$f"
done
cp "$TMP/recog/LICENSE" "$DIR/LICENSE"
git -C "$TMP/recog" rev-parse HEAD > "$DIR/VERSION"
echo "Recog $(cat "$DIR/VERSION")"
