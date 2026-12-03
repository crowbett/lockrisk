# lockrisk

[![ci](https://github.com/crowbett/lockrisk/actions/workflows/ci.yml/badge.svg)](https://github.com/crowbett/lockrisk/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A pull-request check for dependency updates. When a change touches a lockfile, lockrisk looks
up every package version it adds and flags the signs of a supply-chain attack: a version
published hours ago, an install script that just appeared, provenance that went missing, a
different publisher, a name one typo away from a popular package, a yanked release, a known
advisory, or a dependency pulled from git instead of a registry.

It reads only free, keyless public data (the npm registry, the Go module proxy, the crates.io
index, PyPI, deps.dev and OSV), runs in your own CI, and has no third-party Go dependencies.

```
| Severity | Package | Change         | Signal             | Detail                                     |
| high     | `worm`  | 1.0.0 → 1.0.1  | fresh-release      | published 5h ago (2026-12-03 07:00 UTC)    |
| high     | `worm`  | 1.0.0 → 1.0.1  | install-script     | `postinstall` added: `node bundle.js`      |
| high     | `worm`  | 1.0.0 → 1.0.1  | provenance-dropped | 1.0.0 had a provenance attestation; ...    |
```

## GitHub Action

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write # for the comment
jobs:
  lockrisk:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: crowbett/lockrisk@v0.1.1
        with:
          fail-on: high # high | medium | low | none
          min-age: 7d
```

The action posts one comment per pull request and updates it on later pushes. The report also
goes to the job summary. On fork pull requests the token is read-only, so you only get the summary.
At a release tag the action downloads that release's binary and checks its SHA-256 checksum;
at a branch or commit it builds from source. Inputs (`fail-on`, `min-age`, `comment`, `base`,
`github-token`) and outputs (`report`, `exit-code`) are documented in [action.yml](action.yml).

## CLI

Install with Go, or download a binary from the [releases](https://github.com/crowbett/lockrisk/releases)
(each has `checksums.txt` and a build attestation: `gh attestation verify FILE --repo crowbett/lockrisk`).

```sh
go install github.com/crowbett/lockrisk/cmd/lockrisk@latest

lockrisk --base origin/main                  # lockfiles changed since the merge base, vs the working tree
lockrisk --base main --head feature --format json
lockrisk --old old/package-lock.json --new package-lock.json
```

Exit status: 0 when no finding reaches `--fail-on`, 1 when one does, and 2 on an error.

## Supported lockfiles

- npm: `package-lock.json` and `npm-shrinkwrap.json`, lockfileVersion 2 and 3
- pnpm: `pnpm-lock.yaml`, lockfileVersion 5, 6 and 9
- yarn: `yarn.lock`, classic (v1) and berry (v2+)
- Go: `go.sum`. Modules listed only by their `go.mod` hash are skipped, because none of their code is built.
- Rust: `Cargo.lock`
- Python: `uv.lock` and `poetry.lock`

## Docs

- [docs/signals.md](docs/signals.md): every signal, its severity and where its data comes from
- [CHANGELOG](CHANGELOG.md)
