# Contributing to Vigil

Thanks for wanting to help. Bug reports, checks, fingerprints, docs fixes and code are all
welcome. A small, focused change with a clear reason is the easiest kind to review.

- **Questions and ideas:** open an issue. For a bigger change, say what you plan before
  writing much code.
- **Security weaknesses:** never in a public issue. Follow [SECURITY.md](SECURITY.md).

Everyone taking part is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).

## Build and test

Vigil is one Go program. It needs the Go version in [`go.mod`](go.mod); with an older Go
installed, the `go` command downloads the right one by itself.

```sh
go build -o vigil ./cmd/vigil
gofmt -l .                         # prints nothing when everything is formatted
go vet ./...
go test ./...
go test -race ./...
FUZZTIME=30s .github/scripts/fuzz.sh
```

CI runs the same on Linux, Windows and macOS, plus `govulncheck`. Tests must pass on
Windows too: use `path/filepath` for paths and don't compare files byte for byte.

Code that reads untrusted input (banners, feed answers, scope files, targets) has Go fuzz
tests (`func Fuzz...`). When one fails, commit the input Go saves under `testdata/fuzz/`
with the fix.

## Rules that keep Vigil safe

- A check may only read what a service shows, or send one harmless, read-only request.
  No check may change state on a target, guess passwords or exploit anything. Mark a
  check that sends a request as `Active`.
- Nothing about a scanned network (addresses, host names, banners) may leave the machine,
  except to a Signalith server or other destination the operator names.
- Every target is checked against the scope before any packet is sent.

## Code style

- Format with `gofmt` and keep `go vet` clean.
- Prefer the standard library; a new dependency needs a good reason and a license that
  fits Apache 2.0.
- Keep messages people read plain and specific: say what happened and what to change.
- Every source file starts with the copyright and `SPDX-License-Identifier: Apache-2.0`
  lines (`TestEverySourceFileHasALicenseHeader` checks).
- New features and bug fixes come with tests that would fail without the change.
- Keep field names and meanings compatible with Signalith's Vulnerabilities data model
  ([docs/signalith.md](docs/signalith.md)).

## Commits and pull requests

Every change to `main` goes through a pull request; nothing is pushed to `main` directly.
Branch from `main`, keep one topic per pull request, and say what you changed, why, and
how you tested it. Never commit passwords, tokens, keys or real scan data; use the
documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and
`example.com` names.

## License

Vigil is licensed under the [Apache License 2.0](LICENSE). By contributing, you agree
that your contribution is licensed under the same license (inbound = outbound). There is
no contributor license agreement to sign.
