# Review guide

Instructions for automated code review (`.github/workflows/pr-review.yml` hands Claude this file as the base branch has it) and for any agent asked to review a diff. Human reviewers can use it too.

Report what breaks a script or CI job that already runs scanoss-cli, leaks a credential or source code, or gives a user a wrong or incomplete result without saying so. `make check` (gofmt, vet, golangci-lint, tests) and CI already cover style and unit tests; do not repeat them. The rules below come from [README.md](README.md), [CONTRIBUTING.md](CONTRIBUTING.md) and [CLIENT_HELP.md](CLIENT_HELP.md).

## Always flag

- **CLI compatibility.** A removed or renamed command, flag, environment variable (`SCANOSS_*`) or setting name; a changed default; a changed meaning of an exit code. The precedence `--flag > environment > ~/.scanoss/settings.json > default` must hold for every setting, and an empty value must fall through. A change to a documented flag or command with no matching edit in CLIENT_HELP.md.
- **Output compatibility.** Stdout carries only results (`--output`, piped JSON, CycloneDX, SPDX, `raw`); logs, progress and warnings go to stderr. A change to a field name, key order a consumer relies on, JSON shape, `--format` value, or the `scanoss:*` CycloneDX properties without a CHANGELOG entry. Output that differs run to run for the same input (map iteration, goroutine order, clock).
- **Secrets.** The API key (`--api-key`, `SCANOSS_API_KEY`, `api_key` in the settings file) reaching a log line (`--verbose` prints the winning source, never the value), an error string, a debug dump of a request, a URL, or the output. `config list` and `config get` must keep rendering it as `********`. `--ignore-cert-errors` must stay a per-run choice and never be stored; `--ca-cert` adds to the system pool, it does not replace it.
- **What leaves the machine.** `binary scan` sends only opaque IDs, hash versions, hashes and candidate version tokens, never artifact paths; `scan` sends only the fingerprints the command promises; nothing sends file contents, paths outside what the API field needs, or the settings file. A new request field that carries source text, a path or a hostname. A request to an endpoint that is not the configured API URL.
- **Partial failure.** An API error, timeout or truncation (`binary scan` sends at most 500000 hashes per file and says so with `"truncated": true`) that is turned into an empty or successful result without a warning and a non-zero exit where the command promises one; a retry that can duplicate or lose a batch.
- **Scan inputs.** File walking that follows a symlink out of the scanned tree, trusts an archive entry path (zip or tar slip), or reads without a size or depth bound; `scanoss.json` skip and BOM rules applied in a different order than CLIENT_HELP.md documents.
- **Portability.** Code that assumes one OS or architecture in a path that ships on Linux, macOS and Windows (path separators, `notice_unix.go` / `notice_windows.go` pairs, home directory, terminal detection); a new dependency that needs cgo outside `libscanoss/`. A change to `libscanoss/core` exported symbols or `libscanoss.h` that breaks the Python and Node.js wrappers.
- **Changelog.** A user-visible change with no entry under `## [Unreleased]` in `CHANGELOG.md`; a pure refactor or docs change needs none.

## Do not flag

- Style, wording, naming or comment density, unless the name is wrong about what the code does.
- Recorded fixtures under `testdata/`, `go.sum`, and generated API types from the published SDK.
- A missing test for a change the PR proves another way in its description.

## Severity

Mark a finding as important only when you can name the command and input that break and what the user then sees: a script that fails after upgrading, a key in a CI log, a scan that reports success on half its data. Without that, it is a question: ask it as one.
