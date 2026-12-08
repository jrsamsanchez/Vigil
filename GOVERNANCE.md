# Governance

Vigil is a personal open source project led by one maintainer, run the same way as its
sister project [Signalith](https://github.com/jrsamsanchez/Signalith/blob/main/GOVERNANCE.md).

## Roles

| Role | Who | What they do |
| --- | --- | --- |
| Maintainer and project lead | Samuel Sanchez Jr. ([@jrsamsanchez](https://github.com/jrsamsanchez)) | Sets direction and the [roadmap](docs/roadmap.md), reviews and merges pull requests, publishes releases |
| Security contact | The maintainer | Receives private vulnerability reports ([SECURITY.md](SECURITY.md)) |
| Code of conduct contact | The maintainer | Handles reports under the [Code of Conduct](CODE_OF_CONDUCT.md) |
| Contributor | Anyone | Opens issues and pull requests under [CONTRIBUTING.md](CONTRIBUTING.md) |

Most code is written with the help of an AI coding assistant (Claude Code) and checked by
automated review before merge. The maintainer is responsible for every change that is
merged, whoever or whatever wrote it.

## How decisions are made

- Day-to-day changes are decided in pull requests. A change is merged when CI is green,
  it follows [CONTRIBUTING.md](CONTRIBUTING.md), and the maintainer accepts it.
- Larger changes (a new data store, a breaking change to the command line or the API, a
  change to the license) are proposed in a GitHub issue first so anyone can comment.
- Only the maintainer pushes release tags.

## Continuity

The code is Apache 2.0, so anyone may fork it and continue under a new name.
