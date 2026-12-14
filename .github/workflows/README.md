# GitHub Actions Workflows

Automated workflows for building, testing, and releasing the scanoss project.

## Workflows

### 1. CI (`ci.yml`)

**Triggers**: pushes and pull requests.

**Jobs**:
- **test** — Go unit tests + `go vet`. The toolchain job also runs the Go CMS replay and Python matrix guard tests under `testdata`, which `go test ./...` skips.
- **build-cli** — builds the `scanoss-cli` CLI (`go build -o scanoss-cli ./cmd/scanoss-cli`).
- **cyclonedx** — validates the CLI's CycloneDX output against the 1.7 schema with the official `cyclonedx-cli` (pinned, SHA-256 checked), from the invented data in `testdata/cyclonedx` and `pkg/aiusage/testdata`. Run it locally with `scripts/validate-cyclonedx.sh <scanoss-cli> <cyclonedx-cli>`.
- **build-and-test-libscanoss** — builds the shared library on Linux and macOS and exercises the Python and Node.js wrappers.
- **lint** — `gofmt` check + `golangci-lint`.

### 2. Release (`release.yml`)

**Triggers**: tags matching `v*` (e.g. `v0.1.0`); also `workflow_dispatch`.

Releases are produced by **[GoReleaser](https://goreleaser.com)**, configured in
[`.goreleaser.yaml`](../../.goreleaser.yaml).

**Jobs**:
- **build-libscanoss** — reusable workflow (`build-libscanoss.yml`) that builds the C shared libraries; their artifacts are attached to the release.
- **release** — packages the libscanoss libraries into `release-extra/`, then runs GoReleaser, which:
  - cross-compiles the CLI for Linux and Windows with cgo, using `zig cc` (Linux binaries are static),
  - creates per-platform archives + `checksums.txt`,
  - builds and pushes multi-arch **Docker images** to `ghcr.io/scanoss/scanoss` (`:{version}`, `:latest`),
  - creates a **draft** GitHub Release with the binaries, the libscanoss archives, and install notes.
- **release-darwin** — on a macOS runner, builds, signs and notarizes the macOS binaries
  ([`.goreleaser.darwin.yaml`](../../.goreleaser.darwin.yaml)) and adds them to the same draft.
- **checksums** — adds the macOS archives to `checksums.txt`.
- **test-release-binaries** — downloads the release archives and runs `--version`, `--help` and `ai-usage` on Linux, macOS, and Windows.

The CLI needs cgo: reach parses source code with tree-sitter, which is C.

**Release assets** (CLI):

```
scanoss-cli-linux-amd64.tar.gz
scanoss-cli-linux-arm64.tar.gz
scanoss-cli-linux-armv7.tar.gz
scanoss-cli-harmonyos-arm64.tar.gz   # same binary as linux/arm64
scanoss-cli-darwin-amd64.tar.gz
scanoss-cli-darwin-arm64.tar.gz
scanoss-cli-windows-amd64.zip
scanoss-cli-windows-arm64.zip
checksums.txt
```

Plus the libscanoss shared-library archives (`libscanoss-<os>-<arch>.{tar.gz,zip}`)
and the Docker images on GHCR.

> **Credentials**: the release uses the built-in `GITHUB_TOKEN` (with
> `contents: write` + `packages: write` for GHCR), and the `MACOS_SIGN_*` and
> `MACOS_NOTARY_*` secrets to sign and notarize the macOS binaries.
> A Homebrew formula is intentionally not published (it would need a token for the
> separate `homebrew-dist` tap).

### 3. Release check (`release-check.yml`)

**Triggers**: pull requests that change the release build (GoReleaser configs,
release workflows, `Dockerfile`, `go.mod`); also `workflow_dispatch`.

Builds every release binary as a snapshot, without publishing anything, and runs
`ai-usage` with each one on Linux (amd64 and arm64, also inside
`distroless/static`), macOS and Windows. The macOS snapshot is signed and
notarized, so it can be downloaded from the run's artifacts and checked locally.

### 4. Build libscanoss (`build-libscanoss.yml`)

Reusable workflow that cross-compiles the shared library:

- **Linux** (`gcc-aarch64-linux-gnu` for arm64) → `libscanoss-linux-{arch}.so`
- **macOS** (native Intel/ARM) → `libscanoss-darwin-{arch}.dylib`
- **Windows** (MinGW) → `libscanoss-cli-windows-amd64.dll`

It also loads each library through the Python wrapper as a smoke test.

### 5. Vulnerability reachability matrix (`vulnreach-matrix.yml`)

Runs at 03:37 UTC daily, via **Run workflow**, and on PRs touching this workflow
or [the suite](../../pkg/vulnreach/testdata/e2e-real/README.md). Other PRs keep
the fast replay and input guard tests in CI. The full job prepares public
dependencies on Linux and runs the CLI offline. Only public downloads are
needed; no secrets or private worker. A green run means the **33 source
expectations** matched, not that the results are all correct: PyYAML
`safe_load` is a known over-report and REXML text alone is `unknown`, not `unreachable`.
This is not a CMS, UAT or Earnie test.

Successful runs retain `vulnreach-<run-id>-<attempt>` for 30 days: sorted
`results.tsv`, per-project `timings.tsv` and `provenance.txt` (tested SHA, mode, CLI and results SHA-256,
reach version). For PRs the SHA identifies the tested merge, not just the head.
To investigate, download the last good artifact to a separate directory and
reproduce from the repo root at the failed revision:

```bash
SCANOSS_REACH_TIMINGS=1 pkg/vulnreach/testdata/e2e-real/run-matrix.sh > actual.tsv 2> run.log
# Only after a zero exit:
LC_ALL=C sort actual.tsv > actual.sorted.tsv
diff -u /path/to/last-good/results.tsv actual.sorted.tsv
sha256sum actual.sorted.tsv
```

Check `run.log` for toolchain, download or checksum failures first. Never refresh
the digest automatically. For intentional changes, review the actual row diff
against the affected call paths, change the relevant expectations and update the
workflow digest together in a PR. Explain the changed verdicts and adjust the
count and summaries if cases were added or removed.

## Creating a release

```bash
git tag v0.1.0
git push origin v0.1.0
```

The release workflow runs automatically, builds everything, and creates a
**draft** release. Review the draft on the [Releases page](../../releases), then
publish it.

To dry-run without a tag: Actions → "Release scanoss CLI" → "Run workflow" → enter
a version (e.g. `v0.0.0-dev`).

## Installing a released build

```bash
# Linux amd64 — adjust the archive for your OS/arch
wget https://github.com/scanoss/scanoss.go/releases/download/<tag>/scanoss-cli-linux-amd64.tar.gz
tar xzf scanoss-cli-linux-amd64.tar.gz
sudo mv scanoss-cli /usr/local/bin/
scanoss-cli --version
```

On Windows, unzip `scanoss-cli-windows-amd64.zip` and add the folder to `PATH`. See the
[README](../../README.md) and [CLIENT_HELP.md](../../CLIENT_HELP.md) for `go install`,
Docker, and full usage.

## Troubleshooting

- **Release not created** — the tag must match `v*` and be pushed; the `release`
  job runs only on tags (`github.ref_type == 'tag'`).
- **Build fails on a platform** — check the failed job's logs in the
  [Actions tab](../../actions).
- **GoReleaser config** — validate locally with `goreleaser check`.

## Related documentation

- [libscanoss README](../../libscanoss/README.md)
- [Python integration](../../libscanoss/docs/python.md)
- [Node.js integration](../../libscanoss/docs/nodejs.md)
- [Multi-language integration](../../libscanoss/docs/integration.md)
