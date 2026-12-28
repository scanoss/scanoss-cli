# SCANOSS Go Client — Usage Help

Task-oriented recipes for the `scanoss-cli` CLI and Go SDK. For the exhaustive flag
list of any command, run `scanoss-cli <command> --help`. For an overview and
installation, see the [README](README.md).

- [Global options](#global-options)
- [Authentication & endpoints](#authentication--endpoints)
- [TLS / certificates](#tls--certificates)
- [Fingerprinting (`wfp`)](#fingerprinting-wfp)
- [Scanning (`scan`)](#scanning-scan)
- [Resuming a scan (`results`)](#resuming-a-scan-results)
- [AI usage (`ai-usage`)](#ai-usage-ai-usage)
- [Binary scan (`binary scan`)](#binary-scan-binary-scan)
- [SBOM (`sbom`)](#sbom-sbom)
- [Enrich (`enrich`)](#enrich-enrich)
- [Dependencies (`dependencies`)](#dependencies-dependencies)
- [Decoration commands](#decoration-commands) (including `vulnerabilities reach`)
- [`scanoss.json` reference](#scanossjson-reference)
- [Default values](#default-values)
- [Go SDK](#go-sdk)

## Global options

- `-v, --verbose` — enable debug logging to **stderr** (default: warnings and
  errors only). Logs never go to stdout, so they don't interfere with `--output`
  or piped results. Shows the scan flow, each API request (method/URL/status/
  duration), fingerprinting, and more.
- `--version` — print the version (single-sourced from the git tag).
- `--help` — help for any command or subcommand.

```bash
scanoss-cli --help
scanoss-cli scan --help
scanoss-cli --version
```

## Authentication & endpoints

The default endpoint is `https://api.scanoss.com` and **requires an API key**. A
custom endpoint (e.g. an on-prem deployment) via `--api-url` may run keyless.

```bash
# Default endpoint: pass a key (a subscription is required)
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY"

# Reference the key from the environment
scanoss-cli vulnerabilities --purl 'pkg:github/scanoss/engine' --api-key "$SCANOSS_API_KEY"

# Custom / on-prem endpoint may run without a key
scanoss-cli scan ./my-project --api-url https://scanoss.internal.example.com
```

> **Note:** targeting the default endpoint without `--api-key` fails fast with a
> banner (no request is sent). On a `401`, the CLI prints an "Unauthorized" hint.

## TLS / certificates

For self-signed or internal endpoints:

```bash
# Add a CA to the system pool — verification stays on
scanoss-cli scan ./my-project \
  --api-url https://scanoss.internal.example.com \
  --ca-cert /path/to/internal-ca.pem

# Or skip verification entirely
scanoss-cli scan ./my-project \
  --api-url https://scanoss.internal.example.com \
  --ignore-cert-errors        # INSECURE: disables TLS verification
```

`--proxy` overrides `HTTP_PROXY`/`HTTPS_PROXY` for one run and honours `NO_PROXY`.
PAC files are not supported. Both flags are available on every command that
reaches the API, and can be stored with `config set` — see
[README](README.md#proxy-and-custom-ca).

## Fingerprinting (`wfp`)

Generate WFP fingerprints without contacting the API.

```bash
# Fingerprint a folder (to stdout)
scanoss-cli wfp ./my-project

# Fingerprint a single file, save to a .wfp file
scanoss-cli wfp ./src/main.go > main.wfp

# More workers
scanoss-cli wfp ./my-project --threads 20

# Skip files below 100 bytes
scanoss-cli wfp ./my-project --min-size 100
```

Flags: `-t, --threads` (10), `-o, --output`, `--settings`, `--gitignore` (true),
`--min-size` (bytes, default 0), `--max-size` (0 = unlimited), `--all-extensions`,
`--all-folders`, `--all-hidden`, `--skip-headers` (**default true**),
`--skip-headers-limit` (0 = no limit), `--obfuscate` (requires `-o`; see
[Obfuscating paths](#obfuscating-paths---obfuscate)).

`--skip-headers` drops each file's leading licence header, documentation comments
and imports from its fingerprint, so two files sharing nothing but a common
licence block do not look alike to the matcher. Only files whose extension names
a language it recognizes are affected; anything else is fingerprinted whole.

**It is on by default.** Pass `--skip-headers=false` to fingerprint files whole —
note that this changes the WFP, so a fingerprint taken with it off will not match
one taken with it on.

The size bounds mean the same here as on `scan` — see
[Skipping files](#skipping-files).

## Scanning (`scan`)

Fingerprint a folder or file, upload the WFP to the SCANOSS v3 API, and poll until
the scan completes.

```bash
# Scan a folder
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY"

# Scan a single file
scanoss-cli scan ./src/main.go --api-key "$SCANOSS_API_KEY"

# Save results to a file
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY" --output results.json
```

**Tune workers and the upload block size.** The WFP streams through a temporary
file and is uploaded in parallel blocks, so memory stays flat however large the
tree; `--chunk-size` sets the upload block size in bytes.

```bash
scanoss-cli scan ./my-project \
  --api-key "$SCANOSS_API_KEY" \
  --threads 20 \
  --chunk-size 2097152          # 2 MiB blocks (default 1 MiB)
```

**Keep the generated WFP** alongside the scan. The copy is written while the scan
generates it; its entries are in completion order, which varies between runs — use
the `wfp` command when you need byte-reproducible output to diff or hash.

```bash
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY" --save-wfp project.wfp
```

**Scan a pre-generated WFP file** (no fingerprinting):

```bash
scanoss-cli scan wfp project.wfp --api-key "$SCANOSS_API_KEY"
```

> **How it works:** blocks are POSTed to `/v3/wfp/scan` as
> `application/octet-stream` with a `Content-Range` header and a shared
> `X-Scan-Id`. The CLI then polls `GET /v3/wfp/scan/<scan-id>`. The scan id is
> printed as soon as the upload finishes, so an interrupted scan is resumable
> (see [`results`](#resuming-a-scan-results)).

Flags (persistent flags are shared with `scan wfp`): `--api-url`, `--api-key`,
`-f, --format` (`raw`/`spdx`/`cyclonedx`), `--include` (extra output layers — see
[Output layers](#output-layers---include)), `-o, --output`, `--settings`,
`--chunk-size` (1 MiB), `--poll-interval` (2s), `--proxy`, `--ca-cert`,
`--ignore-cert-errors`, `-t, --threads` (10), `--save-wfp`, `--min-size` (bytes,
default 0), `--max-size` (0 = unlimited), `--gitignore` (true),
`--all-extensions`, `--all-folders`, `--all-hidden`, `-i, --identify`,
`-n, --ignore`, `--ranking-threshold` (-1 = off),
`--max-components` (a positive integer or `all`; unset = the server's
defaults), `--skip-headers`
(**default true**, `--skip-headers=false` to disable), `--skip-headers-limit`
(0 = no limit), `--classify-snippets`, `--classify-threshold` (0.7),
`--classify-filter` (see [Snippet classification](#snippet-classification---classify-snippets);
`scan <path>` only), `--obfuscate` (`scan <path>` only), `--path-map`
(`scan wfp` only) — see [Obfuscating paths](#obfuscating-paths---obfuscate).

`-i, --identify` and `-n, --ignore` name a component list; see
[BOM rules](#bom-rules). `--skip-headers` applies while fingerprinting, so
`scan wfp` rejects it — the WFP it is handed was already assembled.

`--max-components` sets how many components the server reports: a positive
integer (leading zeros allowed) or `all`. It is sent as the `max_components`
query parameter on every block of the upload, so the server must support it.
For a full-file match the server reports the best N components of the project
ranking plus up to 3 context picks (folder, file alone, origin), each labelled
in the match's `context`; a snippet block gets up to N candidates; the allowed
set widens to at least N; `all` is no limit. Left unset, nothing is sent and
the server's defaults apply (2 for full-file matches plus the context picks, 1
per snippet block). A value that is not a positive integer or `all` is rejected
before anything is uploaded. `results` does not take it: it only polls a scan
that was already uploaded.

### Obfuscating paths (`--obfuscate`)

In a path-sensitive environment, the file paths and filenames in a fingerprint
can themselves be confidential — they can expose internal project structure,
client names, or product code names. `--obfuscate` keeps them out of what is
uploaded: each file's `file=` line is sent under an opaque id that keeps only the
extension (`0.c`, `1.h`, …) and with its size zeroed, instead of the real path and
size. The engine matches on the extension and the fingerprint hashes, so matching
still works.

The extension is kept only when it is one the matcher recognizes (`.c`, `.go`,
`.py`, …). A suffix that is not — a client or product codename used as an
extension (`Dockerfile.acmecorp`, `config.falcon`), or a dotfile whose whole name
is its "extension" (`.acmecorp`) — is dropped, leaving a bare id like `3`, so no
part of a filename leaks through an unusual extension.

**Effect on matching precision.** Snippet and full-file matching is driven by the
fingerprint hashes, so which files match, their matched line ranges and the
licences they carry are unaffected. What the real path also feeds is secondary: the
engine uses a file's folder and path to help decide which component a file
*originates* from (the `F` folder and `O` origin-by-path context scopes of a
full-file match, and some of the component ranking). With the path hidden those
signals are gone, so the component a file is attributed to, and the order
components are reported in, can be slightly less precise. `scanoss.py` accepts the
same tradeoff. If path-accurate attribution matters more than hiding the paths,
run the scan without `--obfuscate`.

```bash
# Scan without sending any path, filename or file size to the API.
# The results still show the real paths — they are restored locally.
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY" --obfuscate
```

The id-to-path map is kept **only on your machine** and is never uploaded. It is
what turns the ids in the scan result back into real paths, so the results, the
SBOMs and the reports read exactly as they would without the flag.

**What still leaves the machine:** the whole-file hash (a CRC64 of the contents),
the snippet fingerprint hashes, and — for a matched OSS file — the path of that
file *inside the matched open-source component* (never your path). Only your own
paths, filenames and file sizes are withheld.

**Saving an obfuscated WFP for a later scan.** A raw `.wfp` full of opaque ids
cannot be turned back into real paths on its own, so the map is written next to
it as `<file>.map.json`. Pass it back with `--path-map` when you scan the saved
WFP:

```bash
# Generate an obfuscated WFP and its map (requires -o):
scanoss-cli wfp ./my-project -o project.wfp --obfuscate
#   writes project.wfp and project.wfp.map.json

# Likewise from a scan, keeping the uploaded WFP:
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY" \
  --obfuscate --save-wfp project.wfp
#   writes project.wfp and project.wfp.map.json

# Scan the saved WFP later and restore the real paths in the results:
scanoss-cli scan wfp project.wfp --api-key "$SCANOSS_API_KEY" \
  --path-map project.wfp.map.json
```

**Limitations.** The map lives only in the run that produced it, so resuming an
interrupted obfuscated scan with [`results <scan-id>`](#resuming-a-scan-results)
reports the opaque ids, not real paths — re-run the scan, or keep the WFP with
`--save-wfp` and scan it with `--path-map`. Declared-dependency resolution reads
manifests locally and sends no path, so it is unaffected.

### Skipping files

Files are filtered before scanning (build dirs, vendored deps, generated/binary
files, model weights such as `.safetensors`, `.gguf`, `.onnx`, `.pt` and `.bin`,
oversized files). Toggle the sources with flags, or configure project rules
in `scanoss.json` — see [`scanoss.json` reference](#scanossjson-reference).

**There is no minimum file size by default** — however small a file is, it is
fingerprinted unless another rule skips it. Set a floor with `--min-size`:

```bash
# Skip files below 100 bytes
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY" --min-size 100
```

```bash
# Keep files between 100 bytes and 1 MiB
scanoss-cli scan ./my-project \
  --api-key "$SCANOSS_API_KEY" \
  --min-size 100 \
  --max-size 1048576
```

```bash
# Fingerprint everything the built-in lists would drop, and ignore .gitignore
scanoss-cli scan ./my-project \
  --api-key "$SCANOSS_API_KEY" \
  --all-extensions \
  --all-folders \
  --gitignore=false
```

`--all-extensions` drops the built-in *file* rules — extensions, name endings and
exact names — and `--all-folders` the *directory* ones. They are separate switches
because the two exclude very different amounts: a caller who wants every folder
scanned rarely also wants every binary fingerprinted.

`--all-hidden` includes entries whose name begins with a dot, version-control
metadata among them: `.git` is excluded for being hidden, like any other dotted
entry, so asking for every hidden entry gets a scan of the repository objects too.

The size bounds are independent of all three: they are what you asked for, not a
built-in, so they still apply when the built-in skip lists are off.

The two bounds read differently. `--min-size` is literal: `--min-size 0` — the
default — admits every file, because every file is at least 0 bytes. `--max-size`
cannot work that way, since a literal maximum of 0 would exclude everything, so
there `0` means "unlimited". A negative value, or a `--min-size` above a non-zero
`--max-size`, is rejected before any file is read.

**scanoss.json equivalent** (per-project skip rules):

```json
{
  "settings": {
    "skip": {
      "patterns": { "scanning": ["dist/**", "**/*.min.js", "docs/"] },
      "sizes":    { "scanning": [{ "patterns": ["*.bin"], "min": 0, "max": 1048576 }] }
    }
  }
}
```

The two are not alternatives — they compose. `--min-size`/`--max-size` apply to
every file, while a `skip.sizes` rule applies only to the files its `patterns`
match (a rule with no `patterns` matches nothing and is ignored). Use the flags
for a blanket bound, and `skip.sizes` when one file type deserves different limits
from the rest.

### BOM rules

Configure a Bill of Materials in `scanoss.json` (auto-detected in the target, or
pass `--settings`):

```json
{
  "bom": {
    "include": [{ "purl": "pkg:github/scanoss/engine" }],
    "remove":  [{ "purl": "pkg:github/scanoss/scanoss" }],
    "replace": [{ "purl": "pkg:github/wrong/lib", "replace_with": "pkg:github/right/lib@2.1.0" }]
  }
}
```

```bash
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY"            # auto-detected
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY" --settings my-config.json
```

> **Note:** every BOM rule is applied client-side, after results come back, in
> this order:
>
> 1. **`bom.ignore`** (alias `bom.exclude`) drops the components it names from
>    each file's matches. A file left with none is reported unmatched.
> 2. **`bom.identify`** (alias `bom.include`) marks the components it names as
>    `"identified": true` and moves them to the front of their file's matches,
>    so the component you declared leads. Naming an exact version is a stronger
>    claim than naming the component alone, and wins where both apply.
>
>    The flag is written on each matched file's evidence **and** on the component
>    as a summary, because a `path`-scoped rule claims a component in the files it
>    covers and not in the ones outside — which the component-level flag alone
>    cannot say:
>
>    ```json
>    { "purl": "pkg:pypi/west", "identified": true,
>      "evidence": [
>        { "path": "src/west/app/main.py", "identified": true },
>        { "path": "src/west/util.py" }
>      ] }
>    ```
>
>    In CycloneDX the component-level flag rides as a `scanoss:identified`
>    property; the per-file detail appears in `raw` output only.
> 3. **`--ranking-threshold`** drops matches whose component ranks worse than the
>    threshold. Rank is the scanner's ordering of how well a component explains a
>    match — lowest is strongest, and real ranks run 1..9. Two values mean
>    *unranked* rather than *ranked badly* and are never filtered: an absent rank,
>    and `999`, the engine's sentinel for a component it has no ranking
>    information about.
> 4. **`bom.remove`** neutralizes whole files.
> 5. **`bom.replace`** re-points the survivors at their `replace_with` component.
>
> `bom.ignore` and `bom.identify` match a component's **canonical PURL**, not its
> aliases: one project mined from several registries yields catalog entries that
> each carry the others' PURLs, so matching aliases would make one rule claim
> every candidate at once. (`bom.remove` and `bom.replace` do match aliases.)
>
> An entry may be scoped by `purl`, by `path`, or by both; where several cover the
> same file the most specific one wins. **`bom.identify` protects its PURLs from
> every filter** — `bom.ignore`, `bom.remove` and the ranking threshold alike. An
> explicit "this component is here" outranks both a blanket "drop this one" and a
> generic quality bar. (The engine does the opposite with the threshold, letting
> it overwrite the identified flag; reproducing that would discard a component the
> user stated was present because of a rule that names no component at all.)
>
> `--identify` and `--ignore` contribute unscoped PURLs to the same rules, so
> they can be combined with `--settings` (scanoss.py rejects that combination).
> Both accept a SCANOSS component list (`{"components":[{"purl":"..."}]}`),
> CycloneDX, SPDX, or this client's own raw output — the shape is detected from
> the content.

### Output layers (`--include`)

By default a scan reports only the components it detected. `--include` opts into extra output
layers, gathered over both detected and declared components:

| Layer | What it adds |
|-------|--------------|
| `deps` | The project's dependencies. Where a lockfile covers a manifest (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `Gemfile.lock`, `poetry.lock`, `composer.lock`) the dependency graph is resolved from it: every runtime package, direct and transitive, with its edges, and without dev dependencies. Manifests no lockfile covers (`pom.xml`, `go.mod`, `requirements.txt`, …) contribute their declared packages flat. Needs a source tree: `scan wfp`, `results` and `enrich` refuse it. |
| `vulns` | Known vulnerabilities. |
| `licenses` | Declared/concluded licenses per component. |
| `crypto` | Cryptographic algorithms. |
| `geo` | Contributor geographic provenance. |
| `remediation` | Remediation Intelligence per component version (risk band, what limits it, ranked actions), as the API returns it, in `components[].remediation` (raw `schema_version` `2.3`). Exact versions only: a component without one comes back `INVALID_PURL`. A repository match the API answers with the package published from it also carries `alternative_purl` and `alternative_version` (see [`remediation`](#remediation)). |
| `ai` | The AI usage in the source tree, as [`ai-usage`](#ai-usage-ai-usage) reports it (same flags for the rules; `--reachability` is off by default here). Needs a source tree: `scan wfp`, `results` and `enrich` refuse it. |

```bash
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY" --include deps,vulns,licenses
```

Gathering follows `--include`, narrowed to what the chosen `--format` can render: a layer the
format can't represent is **skipped** (not gathered) with an up-front `Skipping <layer>` message.
`raw` renders every layer; `cyclonedx` drops `crypto`/`geo`/`remediation`; `spdx` drops
`vulns`/`crypto`/`geo`/`remediation`.

### SBOM output

```bash
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY" --format spdx      --output sbom-spdx.json
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY" --format cyclonedx --output sbom-cdx.json
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY" --format raw       --output results.json
```

- `raw` — the neutral inventory (components tagged by `scope`, per-component layers inline, and a
  flat vulnerabilities list) wrapped in a versioned envelope. **Default.**
- `spdx` — SPDX 2.3.
- `cyclonedx` — CycloneDX 1.7 (licenses, evidence, vulnerabilities).

Components that share the same identity (PURL + version) are collapsed into one — so the same
package listed in both `package.json` and `package-lock.json`, or detected and also declared, is
emitted once; different versions of the same PURL are kept. In SPDX, multiple licenses on a
component are combined with `AND`.

#### The dependency graph (`--include deps`)

When a lockfile resolves a manifest, the output carries the graph, not just the list, and the
manifest's own range entries (`^1.5.5`) give way to the resolved versions. Dev dependencies are
never included: a package the manifest reaches only through its `devDependencies` (or
`[dev-dependencies]`, `require-dev`, the `development`/`test` groups, Poetry's dev groups) is
left out, and so are the edges into it. A package that is both a dev dependency and reachable at
runtime stays. When the manifests do not say which dependencies are dev (`dev_known: false`),
every package is kept. A lockfile that cannot be read gives an `unknown` root with no packages;
its manifest is not read as a flat list instead.

- `raw` adds a `dependencies` list with one root per manifest a lockfile resolved: `manifest`,
  `lockfile`, `ecosystem`, `status` (`complete`, `partial` or `unknown`), `reason` and `detail`
  when it is not complete, `dev_known`, `direct` (the `purl@version` of each package the
  manifest declares, as this root's lockfile resolved it), `hoisted` (npm package-lock only, for a
  package installed at several versions: the `purl@version` of the copy the manifest's own code
  loads by name; the others are nested), and its `edges` (`from` depends on `to`). A manifest resolved by two lockfiles is two roots, each with its own versions. Which
  components a root reaches is also on their evidence: a manifest path with `match_type`
  `declared` means the manifest declares the package, `transitive` means its lockfile pulls it
  in. A component that is the project's own package (a workspace member, a
  path dependency) is marked `"local": true`. `schema_version` is `2.1`; `2.0` readers can ignore
  the additions.
- `cyclonedx` names the project in `metadata.component` (with a `bom-ref`) and adds one
  `application` component per root, named by its manifest path, with `scanoss:lockfile` and, when
  not complete, `scanoss:reason` properties. `dependencies` lists the project depending on each
  root, each root on the packages its manifest declares, and each package on its own
  dependencies; every component has an entry, so a package with no dependencies says so.
  `compositions` has one entry per root, `complete`, `incomplete` or `unknown`, listing the root
  under `dependencies`. Local packages carry a `scanoss:local` property.
- `spdx` adds a project package the document `DESCRIBES`, one package per root (comment
  `scanoss:root lockfile=… status=…`), and `DEPENDS_ON` relationships: project to roots, roots to
  the packages their manifest declares, packages to their dependencies. Local packages carry the
  comment `scanoss:local`.

`sbom` and `enrich` keep the graph when the input is `raw`; a CycloneDX or SPDX input is read
back as a component list, like `match_index`.

#### Which component a file comes from (`match_index`)

The scanner returns each file's candidate components **origin first**: the first is the component
the file originates from — for a file inside a vendored dependency, that dependency — and the ones
after it redistribute the file (forks, mirrors, packagings, projects that vendor it). The `raw`
output is grouped by component, so every matched file's evidence records where its component stood
in that list, after the BOM rules have run:

```json
{ "purl": "pkg:github/curl/curl",
  "evidence": [ { "path": "lib/url.c", "match_type": "file", "match_index": 0 } ] },
{ "purl": "pkg:github/some-fork/curl",
  "evidence": [ { "path": "lib/url.c", "match_type": "file", "match_index": 1 } ] }
```

- `match_index` `0` is the file's **primary** match. To rebuild a file's candidates, collect its
  evidence across components and sort by `match_index`; the position of an evidence inside its
  component's list (sorted by `path`) says nothing about the file.
- It is absent on `declared` evidence, which has no candidate list, and in documents written by
  earlier versions.
- When two catalog entries of the same PURL and version are collapsed into one component and both
  matched a file, that file keeps one evidence: the better-placed of the two.

Components are listed by the number of files they are the primary match of, then by the number of
files they match, then by `url_hash`. In a self-scan that puts the project first, its vendored
dependencies next and the forks and mirrors of it last.

CycloneDX and SPDX carry the component order but not `match_index`: a CycloneDX
`evidence.occurrences` entry admits only `location`, `line`, `offset`, `symbol`, `additionalContext`
and `bom-ref`, and SPDX Lite has no per-file evidence. The per-file order is `raw`-only.

### Snippet classification (`--classify-snippets`)

A snippet match can be a false positive: the scanner reports a local range and an OSS range that
do not correspond. `--classify-snippets` scores every snippet match with a local classifier and
proposes whether it is one. It is **off by default** and makes extra API calls: scoring needs the
matched OSS file, which the CLI downloads from `/v3/file-contents/` once per distinct file. That
endpoint is public on `api.scanoss.com` and needs no API key. It needs the scanned files on
disk, so it applies to `scan <path>` only.

```bash
# Propose false positives for a person to review
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY" --classify-snippets

# Remove the likely ones, with a stricter threshold
scanoss-cli scan ./my-project --api-key "$SCANOSS_API_KEY" --classify-snippets \
  --classify-threshold 0.9 --classify-filter
```

- `--classify-threshold` is the probability of a false positive at or above which a match is
  proposed as one, strictly between 0 and 1 (default `0.7`). Any other value is rejected before
  anything is uploaded.
- `--classify-filter` removes the snippet matches proposed as false positives, and a component
  left with no evidence goes with them, along with any advisory that named only that component.
  File matches, declared and transitive dependencies, unscored snippet matches and matches a
  `bom.identify` rule claimed are never removed.
- Both are rejected without `--classify-snippets`.

Each scored match records the verdict (`false_positive` or `real`), the probability and the model
version:

- `raw` adds `snippet_classification` to the snippet's evidence:
  `{"verdict": "false_positive", "probability": 0.91, "model_version": "lr-d51f2e100211"}`.
- `cyclonedx` appends it to the occurrence's `additionalContext`, after the ranges:
  `input lines 12-48; oss lines 100-136; classifier false_positive p=0.91 model=lr-d51f2e100211`.
- `spdx` has no per-file data, so the verdict is not carried. `--classify-filter` still applies.

A match that could not be scored (no OSS file hash, an unreadable local file, a failed download)
carries no verdict and is never filtered. After the scan a summary on stderr says how many were
scored, proposed and removed, and how many could not be scored:

```
Snippet classifier (model lr-d51f2e100211, threshold 0.7): scored 52 of 56 snippet matches, 6 proposed as false positives; 4 could not be scored
```

When the server answers 401 or 403 for file contents (for example a self-hosted server that keeps
the endpoint private or needs an API key for it), the summary says so, and nothing was scored.

> **Review, do not trust blindly.** At `0.7` the classifier proposes false positives for a person
> to confirm. On 8 public application repositories (876 snippet matches) it reached a
> false-positive precision of about 0.71 and recall of 0.90 at `0.7`: roughly 3 in 10 proposed
> matches were real. `--classify-filter` therefore drops some real matches; use a higher
> threshold such as `0.9` when filtering, and never use filtering as a substitute for review.

## Resuming a scan (`results`)

Retrieve the results of a scan by the id printed during `scan` (works after a
CTRL+C — the uploaded WFP is resumable):

```bash
scanoss-cli results <scan-id> --api-key "$SCANOSS_API_KEY" --output results.json
```

Polls `GET /v3/wfp/scan/<scan-id>` until complete.

## AI usage (`ai-usage`)

Report where source code uses AI. `ai-usage` builds the call graph of Python, JavaScript and
TypeScript code and matches AI detection rules against its calls; it also lists the MCP servers
that MCP client configs launch. An imported SDK alone is not a finding.

```bash
# Report AI usage with the rules the API serves for your key
scanoss-cli ai-usage ./my-project --api-key "$SCANOSS_API_KEY" --output ai.json

# CycloneDX AIBOM, failing the build on a high or critical risk
scanoss-cli ai-usage ./my-project --api-key "$SCANOSS_API_KEY" -f cyclonedx --fail-on high --output aibom.json

# Python only, test files included
scanoss-cli ai-usage ./my-project --api-key "$SCANOSS_API_KEY" --languages python --include-tests

# Local rules (rule development), no download
scanoss-cli ai-usage ./my-project --rules-dir ./rules
```

What it reports, as `category`:

| Category | Finding |
|----------|---------|
| `model_usage` | The model and provider an AI SDK call selects (`model`, or `model_expr` when the argument is not a literal; `model_resolution` says which). |
| `model_load` | A model load that can run code (`from_pretrained(..., trust_remote_code=True)`, `torch.load` without `weights_only`, pickle). |
| `prompt_flow` | LLM output that reaches a shell, `eval` or SQL. |
| `mcp_server` | An MCP server a client config (Claude Desktop, `.mcp.json`, VS Code, Cursor, Cline, Windsurf, Zed) or the code launches or connects to. A value the code does not fix is reported as an expression (`*_expr`) only when it says where the value comes from (a name, `os.getenv("X")`, `process.env.X`); any other expression may hold a credential and is not reported. A URL keeps only its host and the path words `mcp`, `sse`, `api` and the like, with other segments shown as `***`; launch arguments are never reported. |

**Rules.** The AI rules are downloaded from the SCANOSS API with your API key (`--ruleset`,
default `ai@latest`), verified, and cached encrypted under `~/.scanoss/scanoss-cli/cache/rulesets`.
A cached copy is used until it expires (24 h for `latest`, 7 days for a pinned version); when the
API is unreachable an expired copy is used up to `--max-stale-age` (default `30d`, at most `90d`;
`0` never uses one), unless `--strict`. `--no-cache` downloads again. The rules are unpacked
only while the scan runs, and an interrupted run removes them. `--rules-dir` uses a local
directory of rule card files instead, with no download.

**Ruleset signing keys.** A downloaded ruleset is used only when its lease is signed by a trusted
key. Built in: `srv-2026-11`, the SCANOSS API's key, for every API URL, and `uat-2026-11` for
`uat.scanoss.com` only. An API with another key (an on-premise or lab deployment) fails with exit
code 3 and `untrusted lease signing key "<id>"`; trust it with
`SCANOSS_RULESET_PUBKEYS=<id>:<base64 Ed25519 public key>[,<id>:<key>...]`, which the API's
operator publishes. A key with a built-in id replaces the built-in key. The same keys verify the
`vulnerabilities reach` cards.

**Output.** `raw` (default) writes an `ai_usage` section in the raw document; `-f cyclonedx`
(alias `aibom`) writes a CycloneDX 1.7 AIBOM: providers as services, models as
`machine-learning-model` components, local MCP servers as components, risks as vulnerabilities.

```json
"ai_usage": {
  "format": "scanoss-ai-usage/1",
  "rules": [ { "source": "remote", "name": "ai", "version": "v0.0.4", "checksum_sha256": "…",
               "lease": { "expires_at": "…", "signing_key_id": "srv-2026-11" } } ],
  "reachability": "enabled",
  "summary": { "findings": 1, "by_category": { "model_load": 1 }, "by_risk": { "high": 1 } },
  "findings": [
    { "rule_id": "ai.model-load.from-pretrained-trust-remote-code", "category": "model_load",
      "tier": "private", "file": "app/web.py", "line": 12, "reachability": "reachable",
      "entry_point": { "file": "app/web.py", "line": 10, "kind": "flask_route", "route": "POST /load" },
      "metadata": { "ai": { "type": "model_load", "provider": "huggingface", "api": "transformers.from_pretrained",
        "model": "mosaicml/mpt-7b", "model_resolution": "literal", "risk": "high", "owasp": "LLM03", "cwe": ["CWE-94"] } } }
  ]
}
```

**Flows.** A `prompt_flow` finding of a flow rule lists the places the model's output passes, from
the call that returns it to the sink, as `flow` (`file`, `line`, `kind`, `function`); its `source`,
`sink`, `provider` and `model` come from the ends of that flow. A flow cut short is marked
`flow_truncated` and its reachability is `unknown`. A rule card this version cannot read is skipped
with a warning naming the rule, file and reason, and counted in the ruleset's `skipped_cards`; the
rest of the scan runs.

**Reachability.** Each source finding is `reachable` from an `entry_point` (a framework route,
a `main`, top-level code), `unreachable`, or `unknown`; MCP servers in code get one too, those in
configs are `not_applicable`.
`--reachability=false` skips the walk.

**MCP verdicts.** Each server, in a config or in code, that launches a package (`npx`, `uvx`,
`pipx`, `docker`, …) is looked up in the SCANOSS vulnerabilities API:

| Verdict | Meaning | Risk |
|---------|---------|------|
| `malicious` | A malicious-package advisory names the package | `critical` (`high` when the version is not pinned) |
| `vulnerable` | Advisories affect the pinned version | `high` |
| `unpinned` | No version: whichever version is latest runs | `low` |
| `clean` | No advisory for the pinned version | `info` |
| `unknown` | Nothing to look up (a local script, a remote URL), or no API key | `info` |

A server on a reserved domain (`example.com`, `.invalid`, `.test`, …) is marked `placeholder` and
not looked up.

With an API key, a lookup that fails (unreachable API, rejected key, rate limit) ends the run
with exit code 1 and writes nothing, for servers in code as for those in configs. Without a
key the servers are reported `unknown`, with a warning.

**Exit codes.** `0` ok; `1` error, including MCP verdicts that could not be looked up; `2` a
finding at or above `--fail-on` (`critical`, `high`, `medium`, `low`); `3` no AI rules (no API
key, rules not downloadable, or none for the requested languages).

Flags: `--languages` (`python`, `javascript`, `typescript`, `json` for MCP configs; MCP servers in code come with their language; default all),
`--include-tests`, `--reachability`, `-f, --format` (`raw`/`cyclonedx`/`aibom`), `-o, --output`,
`--fail-on`, `--ruleset`, `--rules-dir`, `--no-remote-rules`, `--no-cache`, `--max-stale-age`,
`--strict`, plus the auth and TLS flags.

## Binary scan (`binary scan`)

> **Experimental:** `binary` is currently hidden from `scanoss-cli --help` while binary scanning is
> validated in UAT. It can still be invoked directly as `scanoss-cli binary scan ...`.

Identify the open source components inside compiled binaries and packaged archives. `binary scan`
reads ELF, Windows PE (`.exe`, `.dll`), macOS Mach-O (including universal), Java archives
(`.jar`, `.war`, `.ear`, including nested JARs), Electron `.asar` archives, and PyInstaller
executables on this machine, extracts local metadata (Go build info, Cargo registry paths, Maven
`pom.properties`, Python `dist-info`/`egg-info` metadata, npm `package.json`, and embedded
PyInstaller native libraries), and asks the SCANOSS API to identify compiled native components.
Each identification request includes fresh opaque file IDs, hash versions, hashes and **candidate
version tokens in plain text**. These tokens can include dotted numbers that are not actual
versions. The prefix of each token is hashed. File paths, binaries and local metadata stay local
(except exact PURL and version pairs sent when `--crypto-reachability --include-metadata-crypto` is enabled). Reports
include paths, so review them before sharing.

```bash
# One executable
scanoss-cli binary scan ./bin/server --api-key "$SCANOSS_API_KEY"

# Add component-level crypto traces through mined dependencies (JSON)
scanoss-cli binary scan ./bin/server --crypto-reachability --api-key "$SCANOSS_API_KEY"

# A directory tree (searched recursively), written to a file
scanoss-cli binary scan ./firmware-root --api-key "$SCANOSS_API_KEY" --output binaries.json

# A container image (docker save), as a CycloneDX BOM
docker save myapp:latest -o myapp.tar
scanoss-cli binary scan myapp.tar --api-key "$SCANOSS_API_KEY" --format cyclonedx --output myapp.cdx.json

# A container image from a registry, without pulling it locally first
scanoss-cli binary scan ghcr.io/owner/image:tag --api-key "$SCANOSS_API_KEY"
scanoss-cli binary scan docker://nginx:latest --api-key "$SCANOSS_API_KEY" --platform linux/arm64
scanoss-cli binary scan nginx@sha256:<digest> --api-key "$SCANOSS_API_KEY"
```

The input is an ELF, PE, Mach-O, `.jar`/`.war`/`.ear` or `.asar` file, a directory, a container image tarball (`.tar`, as `docker save`
writes it) or a container image reference. Of an image, the layers are applied in order
(whiteouts included) and the files of the final filesystem are scanned. Files that are not a supported binary or archive format
are skipped (the count is logged and kept in the JSON as `skipped_files`). Symbolic links and
`.git` directories are not followed.

How the argument is read:

1. An existing file or directory always wins, exactly as before: `binary scan app:1.0` scans a
   local file named `app:1.0` when there is one.
2. Otherwise, when no such path exists, the argument is pulled from its registry when it is
   plainly an image: it starts with `docker://` or `oci://`, or it carries a tag or digest
   (`nginx:1.27`, `ghcr.io/owner/image:tag`, `registry.example.com:5000/repo@sha256:...`). A
   name without a registry host is a Docker Hub image, as with `docker pull`. A path that exists
   but cannot be read (permission denied, a file where a directory is expected) is reported as
   such and never pulled.
3. Anything else is a path and is never pulled: `build/server`, `./build/server`, `nginx`,
   `dist.linux/server`, `ghcr.io/owner/image` without a tag. When it does not exist the error is
   the missing-path error, as before (with a hint to add a tag or write `docker://` when the
   argument could name an image). A build step that failed to write `build/server` must not turn
   into a scan of someone else's `docker.io/build/server` image, nor send a directory name to DNS
   or a registry.
4. A missing path that also fails to pull gives one error naming both: `<arg>: not a file or
   directory, and pulling it as an image failed: <registry error>`, so a typo in a path is not
   hidden behind a registry authentication error.

Pulling an image:

- The pull goes to the image's registry, never to the SCANOSS API. Credentials come from your
  Docker config and credential helpers (`docker login`, `DOCKER_CONFIG`); a public image needs
  none. The CLI does not send registry credentials or the image reference to the SCANOSS API.
- `--proxy` and `--ca-cert` apply to the registry requests too; `HTTP_PROXY`, `HTTPS_PROXY` and
  `NO_PROXY` are honoured as usual. `--api-url`, `--api-key` and `--ignore-cert-errors` do not:
  they are for the SCANOSS API only. The registry's certificate is always verified, against the
  system pool plus `--ca-cert`, so registry credentials never go to an unverified server and the
  scanned image cannot be substituted; a warning says so when `--ignore-cert-errors` is set.
- From a multi-platform image `--platform` picks one image (default `linux/amd64`; code signatures
  are computed for both `linux/amd64` and `linux/arm64` ELF binaries, and strings and tables of
  other platforms still count). When the image has no such platform the error lists the ones it
  has. An image with a single platform is scanned as it is, with a warning when its platform
  differs.
- The layers are downloaded into a temporary image tarball under the system temporary directory
  (`TMPDIR`), removed when the scan ends. Layers must be gzip-compressed or uncompressed tar
  (zstd layers are refused), and their compressed size is bounded at 4 GiB. A registry that does
  not answer a request within a minute fails the pull, and a whole pull is bounded at one hour.
- The project name in the CycloneDX BOM is the repository and tag or digest (`image:tag`).

What is sent for each ELF, PE or Mach-O file (hash versions `codesig-1` and `binsig-1`, sent with every request):

| Field | Source |
|-------|--------|
| `id` | A fresh opaque identifier, used only to match the response to the file. |
| `codesig` | Code signatures of the functions of an ELF (x86-64 or AArch64), Windows PE (x86-64), or macOS Mach-O (x86-64 or arm64) binary, stripped or not. |
| `strings` | Hashes of the binary's string literals. |
| `tables` | Hashes of windows over its constant tables. |
| `version_strings` | A literal followed by a version number, as the binary prints it ("OpenSSL " then `3.0.13`): the hash of the literal and the number, `{"hash": "<16 hex>", "version": "3.0.13"}`. The API keeps the ones it indexes as candidate versions. |

For a standalone banner such as `SSH-2.0-libssh2_1.11.1`, the CLI hashes the entire
`SSH-2.0-libssh2_` prefix and sends `1.11.1` as the candidate library version.
The `2.0` is the SSH protocol version, not the library version.

Binaries whose code cannot be signed (unsupported architectures, Go binaries, which carry no
unwind tables, or binaries lacking `.eh_frame`/`.pdata`/`LC_FUNCTION_STARTS`) still contribute their
strings and tables. ELF strings come from allocated, non-executable `SHT_PROGBITS` sections
such as `.rodata` and `.data`, not the dynamic string table (`.dynstr`).
For PE and Mach-O, strings and tables are read from the data sections (PE `.rdata`, `.data`;
Mach-O `__TEXT,__cstring`, `__TEXT,__const`, `__DATA,*`; every slice of a universal file) with
the same rules as for ELF, so the same library built for Windows or macOS carries the same string
hashes as its Linux build and the API can identify it from them. Each hash is 8 bytes, written as 16
lowercase hex digits. Requests group up to `--batch-size` files (default 20) and 400000 hashes.
A file above that hash limit gets its own request. If the API omits, repeats or returns an
unexpected file ID, the scan fails instead of assigning the reply to the wrong file.

The API takes at most 500000 hashes for one file. A file with more is sent truncated, keeping
all version strings (they are tiny), then code signatures, then strings, then tables, each in
sorted order so the cut is the same on every run. Tables are the first to go: strings identify a
component on their own. A warning is printed, the JSON entry has `"truncated": true`,
and the CycloneDX occurrence of that file carries `truncated` in its `additionalContext`.

What an artifact states about itself is read locally, with no request, and reported as
`metadata`: Go build info (`go-buildinfo`), Rust Cargo registry paths (`cargo-registry-path`),
Java Maven `pom.properties` (`maven-pom-properties`), Electron ASAR `node_modules/*/package.json`
(`npm-package-json`), and PyInstaller `dist-info`/`egg-info` metadata (`python-metadata`) plus
interpreter minor version (`pyinstaller-cookie`). Embedded native binaries inside a PyInstaller
executable are fingerprinted as additional artifacts named `<file>!<entry>`.

Flags (besides the [API flags](#authentication--endpoints)):

| Flag | Default | Meaning |
|------|---------|---------|
| `-f, --format` | `json` | `json` or `cyclonedx` |
| `--crypto-reachability` | off | Request crypto findings, including transitive paths, for confirmed native versions (JSON only) |
| `--include-metadata-crypto` | off | Also send exact local metadata PURLs (Go, Cargo, Maven, PyPI, npm) with `--crypto-reachability` |
| `--batch-size` | `20` | Most files identified in one API request |
| `--platform` | `linux/amd64` | Platform (`os/arch[/variant]`) pulled from a multi-platform image reference |
| `-o, --output` | stdout | Output file |

JSON output, one entry per ELF, PE, Mach-O, JAR/WAR/EAR, ASAR or embedded PyInstaller binary (`<file>!<entry>`):

```json
{
  "format": "scanoss-binary-scan/1",
  "codesig_version": "codesig-1",
  "binsig_version": "binsig-1",
  "kb": {"tables": "<generation>"},
  "artifacts": [
    {
      "path": "usr/bin/foo",
      "truncated": true,
      "components": [
        {
          "purl": "pkg:github/openssl/openssl",
          "version": "3.0.13",
          "versions": ["3.0.13"],
          "evidence": {"codesig_specific": 412, "strings_specific": 57, "tables": 3, "score": 61.5,
                       "table_windows": 12, "version_strings": 1, "version_from": "code"},
          "confidence": "present"
        }
      ],
      "metadata": [
        {"via": "go-buildinfo", "name": "stdlib", "version": "1.25.0", "purl": "pkg:golang/stdlib@1.25.0", "exact": true}
      ]
    }
  ],
  "skipped_files": 12
}
```

`version` is set when the evidence singles out one release. When it does not, `version` is
absent and `versions` lists the candidates. The optional `evidence.version_from` names the rule
that selected the version or candidates. For example, `code` means an inference from matching
functions, not a version read directly from the file. In the answer, `version_strings` counts
matching version prefixes and `table_windows` counts matching constant-table windows. `path`
is relative to the input (for an image, the path inside the image).

CycloneDX output (1.6) has one component per purl and version, with `evidence.occurrences` listing
the files it was found in. Each occurrence's `additionalContext` is a JSON string containing
the file's `binary` result (the same component object as above), local `metadata_via` sources,
or both, plus `truncated` when applicable. A component without a single version has no version
in its purl. Component properties (`scanoss:candidate_versions`, `scanoss:confidence`,
`scanoss:score`, `scanoss:evidence`, `scanoss:version_from` and `scanoss:identified_via`) appear
only when all occurrences agree on that property.

### Crypto reachability for binary components

With `--crypto-reachability`, the CLI also sends each distinct **native component PURL and
literal version** returned by the API to `POST /v3/cryptography/reachability/component`, one
request per release, with trace options. By default, no local paths, file contents or local
metadata (Go build info, Cargo, Maven, PyPI, npm) are sent. Passing `--include-metadata-crypto`
explicitly opts into also sending exact local metadata PURLs and versions (which may include
private module names or internal hostnames).
The CLI uses only `confidence: present` detections with one explicit, unambiguous `version`
from an untruncated artifact. It never picks a version from `versions`. Detections it cannot
query count toward `crypto_reachability.skipped_detections`. Repeated eligible detections
share one result, matched by `purl` and `version`.

Read `crypto_reachability.results[]` alongside `artifacts[]`. Each result describes the
identified release and **its mined dependencies**. Another library detected in the binary
does not override a dependency version. This is not a full dependency list.

- `ready`: the API served that exact PURL and version. `component.finding_count` counts assets,
  not files. In `component.findings[]`, look for `dependency_info` and assets with
  `source: indirect` under `cryptographic_assets`. The report retains the API's reachability
  verdicts, up to three call chains per asset, crypto entry points and supporting calls.
- `partial`: the exact report is available but `missing_components` identifies gaps in the
  dependency graph. Even zero findings here cannot rule out cryptography.
- `fallback` or `version_mismatch`: no findings are attributed to the requested release.
  `no_info`, `deadline`, `request_failed` and `invalid_response` also mean unknown, not zero.

A path starts from a component's entry points, not necessarily the scanned executable.
Use the asset's `reachability` value, not just the presence of a chain: a chain confined to a
dependency can coexist with `unreachable` from the root. The CLI reports
`application_reachability: "unknown"`; it does not prove execution or even that an indirect
dependency is shipped.

The CLI writes the report and exits **1** if any attempted lookup is not `ready`.
Skipped detections alone produce a warning, not a failure. No eligible releases means
no crypto assessment, not a clean scan. Without this flag the CLI makes no crypto requests.

## SBOM (`sbom`)

Produce an SBOM from a scanoss raw inventory, or convert an existing SBOM between formats —
offline. The input format is detected from the file content.

```bash
# SPDX -> CycloneDX
scanoss-cli sbom bom.spdx.json --format cyclonedx --output bom.cdx.json

# CycloneDX -> SPDX
scanoss-cli sbom bom.cdx.json --format spdx --output bom.spdx.json

# scanoss raw result -> CycloneDX or SPDX
scanoss-cli sbom results.json --format cyclonedx --output bom.cdx.json
```

Inputs: a scanoss **raw inventory** (the `scan` raw output), CycloneDX, or SPDX (JSON) — detected
from content. Target (`-f, --format`): `cyclonedx` or `spdx`. Conversion is **best-effort**: data
the target can't represent is dropped — e.g. SPDX 2.3 has no vulnerability model, so
vulnerabilities are omitted (with a warning) when converting to spdx. A raw document's
`ai_usage` section becomes the same AIBOM entries `ai-usage -f cyclonedx` writes; SPDX drops it
(with a warning).

Flags: `-f, --format` (`cyclonedx`/`spdx`), `-o, --output`.

## Enrich (`enrich`)

Decorate an existing inventory or SBOM with purl-keyed layers through the SCANOSS API — no
source tree, no fingerprinting, no re-scan. Because it is keyed purely by PURL, it is
**re-runnable** (e.g. weekly) to refresh the layers against the same file.

```bash
# Refresh vulns/licenses/crypto on a raw inventory (raw in, raw out)
scanoss-cli enrich inv.json --include vulns,licenses,crypto --api-key "$SCANOSS_API_KEY" > enriched.json

# Enrich an SPDX document (spdx in, spdx out)
scanoss-cli enrich sbom.spdx.json --include licenses --api-key "$SCANOSS_API_KEY" > enriched.spdx.json

# Enrich a CycloneDX document and convert to SPDX in one pass
scanoss-cli enrich sbom.cdx.json --include licenses --format spdx --api-key "$SCANOSS_API_KEY" > enriched.spdx.json
```

Inputs: a scanoss **raw inventory** (the `scan` raw output), CycloneDX, or SPDX (JSON) —
detected from the file content. Layers (`--include`): the purl-keyed layers `vulns`,
`licenses`, `crypto`, `geo`, `remediation`. `deps` is **not** an enrich layer — dependency analysis needs a
manifest/source tree and can't be derived from a components list, so `--include deps` errors.

The output format **defaults to the input's** (raw→raw, cyclonedx→cyclonedx, spdx→spdx); use
`-f, --format` to convert in the same pass. A layer the output format can't represent is
**skipped** up front with a notice (`spdx` skips vulns/crypto/geo/remediation, `cyclonedx` skips
crypto/geo/remediation) — the same capability rules as `scan`. Enrichment is non-fatal: a failed service
is logged and skipped, and a partial result is still written.

Flags: `--include`, `-f, --format` (`raw`/`spdx`/`cyclonedx`), `-o, --output`, plus the auth
flags (`--api-url`, `--api-key`, `--ignore-cert-errors`).

## Dependencies (`dependencies`)

Two modes.

**Local mode** — parse manifest files under a path and query the API:

```bash
scanoss-cli dependencies ./my-project --extract-local --output deps.json
```

Local mode reads the manifests of Node.js, Python, Maven, Gradle, Go, Ruby, .NET and Conan
(`conanfile.txt` and `conan.lock`). A `conanfile.py` is Python code and is not read: it is listed
as a file that could not be read, so run `conan lock create .` and commit the `conan.lock`. A
Conan version range in `conanfile.txt` is a requirement, not a version: where a `conan.lock` is
beside it, the exact versions come from the lock and the `conanfile.txt` is not listed again.

Add `--graph` to print the dependency graph resolved from the lockfiles instead:
one JSON graph whose nodes are `purl@version` and whose roots are the manifests,
each with its members, edges and status. It reads `package-lock.json`,
`npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`,
`Gemfile.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `composer.lock`,
NuGet's `packages.lock.json`, `gradle.lockfile`, Conan's `conan.lock` and `go.mod`, skipping the
same directories as `--extract-local`. `Pipfile.lock`, `gradle.lockfile`, `go.mod` and a Conan 2
`conan.lock` record no edges, so their roots are `partial` with `edges_unknown`.

```bash
scanoss-cli dependencies ./my-project --extract-local --graph
```

Add `--format raw|cyclonedx|spdx` to render the dependencies as an inventory instead, in
the same shape `scan --include deps` writes, with no API call: the lockfiles
(`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `Gemfile.lock`,
`poetry.lock`, `composer.lock`, `conan.lock`) are resolved into the dependency graph, without dev
dependencies, and manifests no lockfile covers are listed flat. See
[The dependency graph](#the-dependency-graph---include-deps) for what each format carries.

```bash
scanoss-cli dependencies ./my-project --extract-local --format cyclonedx --output deps.cdx.json
```

**API mode** — query a component's dependencies (`--requirement` is optional):

```bash
# Direct dependencies
scanoss-cli dependencies --purl 'pkg:github/scanoss/engine' --requirement '5.4.7' \
  --api-key "$SCANOSS_API_KEY"

# Transitive dependencies, custom depth/limit
scanoss-cli dependencies --purl 'pkg:github/scanoss/engine' --requirement '5.4.7' --transient \
  --depth 5 --limit 20 --api-key "$SCANOSS_API_KEY"
```

Flags: `--extract-local`, `--graph`, `-f, --format` (with `--extract-local`: `raw`/`cyclonedx`/`spdx`),
`--purl`, `--requirement` (optional), `--transient`,
`--depth` (10), `--limit` (10), `--api-url`, `--api-key`, `--ignore-cert-errors`,
`-o, --output`.

Endpoints: direct → `POST /v3/dependencies/dependencies`;
transitive → `POST /v3/dependencies/transitive`.

## Decoration commands

Query the SCANOSS v3 API about components. Each command is a parent with one
subcommand per operation; running it bare uses the **default** operation. Input is
a list of PURLs (repeat `--purl`, or pass `--input`), split into chunks and queried
concurrently.

**Shared flags:** `--purl` (repeatable), `--requirement` (default version/range),
`--input` (PURL file), `--chunk-size` (PURLs per request, 10), `-t, --workers`
(max concurrent requests, 5), `--api-url`, `--api-key`, `--ignore-cert-errors`,
`-o, --output`.

The `--input` file is either newline-delimited `purl[,requirement]`, or JSON
`{"components":[{"purl":"...","requirement":"..."}]}`.

### `vulnerabilities` — `components` (default), `cpes`

```bash
scanoss-cli vulnerabilities --purl 'pkg:github/scanoss/engine' --api-key "$SCANOSS_API_KEY"
scanoss-cli vulnerabilities cpes --purl 'pkg:github/scanoss/engine' --api-key "$SCANOSS_API_KEY"
```

#### `vulnerabilities reach <path>` — does the project reach the vulnerable code?

For each advisory that affects a dependency of the project, decides whether the project's code
reaches the vulnerable code. The vulnerability cards come from `--rules-dir` (a local directory)
or, without it, from the ruleset the SCANOSS API serves (`--ruleset`, default
`vuln-cards@latest`), which needs an API key (`--api-key`, `SCANOSS_API_KEY` or
`config set api_key`; exit code 3 without one). The cards are cached like the AI rules; a cached
`latest` is used for an hour, then the API is asked whether a newer release is out (a lookup, not a
download). stderr says which release the run used and how old the cached copy is
(`Vulnerability cards: 26052 (vuln-cards v0.1.54, cached 38m ago; --no-cache downloads again)`),
and the JSON report and the VEX document carry it (`vuln_rules_version`, `scanoss:vuln_rules_version`).

The CLI resolves dependencies before fetching or reading rules. Manifest warnings can appear before
a rules error (exit 3). If resolution fails, the CLI returns that error without checking the rules.

The CLI downloads the same ruleset and decodes the language directories needed by the dependency
inventory, including transitive dependencies and unresolved versions. It keeps C and C++ together,
loose files and unknown directory layouts. An empty inventory, an unknown ecosystem or a selection
without usable rules triggers a full load. The count on stderr and the JSON field `invalid_cards` cover only
the cards loaded for this run. A skipped language can contain invalid cards without appearing in the report.

Two modes:

- `--offline` (default): everything is decided on this machine, from the dependency sources found
  here.
- `--offline=false`: the pinned dependencies and the call sites of your code (never the source
  files) are posted to `<api-url>/v3/vulnerabilities/reachability/application`, with the same API
  key, proxy and CA settings as the other commands. The API holds the call graphs of published
  dependency versions and answers for every dependency it has one for. The ones it holds no data
  for are decided on this machine, as in the offline mode, building graphs only for them and for
  the dependencies that lead to them. So are the ones whose stored graph the API reports outdated
  (`graph_stale`: mined by an older analyzer than the server answers from). With
  `--no-offline-fallback` they stay `unknown` instead, with reason `dependency_without_graph`, or
  `graph_stale` for an outdated server graph, which the table reports as "graph outdated on
  server". A missing graph does not prevent a version check. With this flag, JSON keeps
  `not_affected_version` entries for the exact package and version even when the API returns
  no verdicts. If a verdict (including `unknown`) conflicts with an exclusion for the same
  advisory or alias, the verdict takes precedence. Version exclusions do not count as graph
  coverage. The summary counts the merged verdicts, and the rules version
  the server used is recorded as `vuln_rules_version` in the JSON report and as the
  `scanoss:vuln_rules_version` property of the VEX document. A refused request (`INVALID_REQUEST`,
  `UNSUPPORTED_SCHEMA`), an HTTP error or a network failure ends the run with exit code 1.
  It also looks up, in the API's vulnerability service (`/v3/vulnerabilities/vulnerabilities`),
  the advisories of the pinned versions and sends their ids as `known_advisories`, so the server
  can tell which ones no card covers and record them as demand for one; if that lookup fails the
  run warns and goes on without it.
  The endpoint is not in production yet, so the default stays `--offline`.

Set `SCANOSS_REACH_TIMINGS=1` to print a diagnostic line on stderr. The prefix
`SCANOSS_REACH_TIMINGS ` precedes a JSON object with elapsed milliseconds for
`fetch_ms`, `parse_ms`, `resolve_ms`, `analyze_ms`, `render_ms` and `total_ms`.
The command can emit this line even on failure, so check the exit code first.
Zero can mean a skipped stage or less than one millisecond. The timing record
contains no paths or credentials. Other diagnostics may include file paths.
The setting leaves the report unchanged.

```bash
scanoss-cli vulnerabilities reach ./my-project --rules-dir ./vuln-cards
scanoss-cli vulnerabilities reach ./my-project --rules-dir ./vuln-cards \
  --format cyclonedx-vex --output vex.json --fail-on reachable
# cards from the API, verdicts from the API where it has data
scanoss-cli vulnerabilities reach ./my-project --offline=false --format json
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--rules-dir` | none | Directory of vulnerability card files (`scanoss-cards/3`); without it the ruleset is downloaded |
| `--ruleset` | `vuln-cards@latest` | Ruleset to download, `name@version` (needs an API key) |
| `--no-cache` | off | Download the cards again and refresh the cache |
| `--offline` | `true` | `false` asks the SCANOSS API first (see above) |
| `--no-offline-fallback` | off | With `--offline=false`: leave the dependencies the API has no data for, or an outdated graph for (`graph_stale`), `unknown` instead of analyzing them here |
| `--api-url`, `--api-key`, `--proxy`, `--ca-cert` | as other commands | API endpoint and credentials |
| `--format`, `-f` | `table` | `table`, `json` or `cyclonedx-vex` (CycloneDX 1.6) |
| `--output`, `-o` | stdout | Output file |
| `--fail-on` | off | Exit 2 when a verdict is `reachable`, or `conditional` or worse, or `unknown` or worse |
| `--max-chains` | `5` | Call chains kept per advisory (the table prints the shortest) |
| `--python-packages` | none | Extra virtual environments or site-packages to read installed Python distributions from |
| `--include-tests` | off | Also read test files |
| `--all` | off | Table: list every verdict (by default, above 15 undecided ones are counted by reason) |
| `--scan-results` | none | SCANOSS scan result of the project (v3 JSON or `scan --format raw`): the C and C++ components (`pkg:github`) copied into the tree by file match are analyzed on this machine (see below) |

CycloneDX VEX exports `reachable`, `unreachable`, `conditional` and `unknown` as `in_triage` without
a justification. Reachability alone cannot establish exploitability or rule out impact. Read the
verdict from `scanoss:reachability` and, when available, the reason and shortest chain from
`scanoss:reachability_reason` and `scanoss:call_chain`. A `not_analyzed` advisory has no VEX statement.
For a `reachable` or `conditional` verdict, check `analysis.detail` for
`(trigger only; no confirmed path to the root cause)`. This note is not a VEX property.
It does not change the verdict, the triage state or `--fail-on`.

If the analysis cannot rule out a call because a graph is missing, a card is partial, or a target
matched by name only, it reports `unknown` (`dependency_without_graph`, `partial_card` or
`lenient_target_resolution`). A partial card can still yield `unreachable` if no code calls into
the dependency (`dependency_not_entered`). This verdict also stays in triage. An advisory reached only from
functions your entry points never call (dead code) is `unknown` with reason `only_from_uncalled_code`,
with its chains, when the project has a recognized entry point (`main`, a framework handler).

The table's WHY column names the target of the shortest chain for `reachable`. It shows the same
trigger-only note as VEX when at least one target is reachable and every reachable target is a
trigger. This does not rule out a path to the root cause. For automated checks, use the JSON
`targets` array: inspect `role` for every target with `reachability` set to `reachable`.
The `--max-chains` limit can hide a path to a root cause from the displayed chains.

For `unknown` and `not_analyzed`, WHY gives the reason followed by its code. A card the rules
pipeline parked (generated but not confirmed) reads `card parked (low confidence)`. JSON reports the
reason `card_parked` and lists those verdicts in `parked_cards` with the
gate's `park_reason`. A card that names no vulnerable function and is not parked keeps `no_sink`. Decisive verdicts
(`reachable`, `conditional`, `unreachable`) are always listed; above 15 undecided ones (`unknown`,
`not_analyzed`), the table counts them by reason instead, and `--all` lists them. `--fail-on` counts
every verdict either way; `--format json` lists them all.

Dependencies are resolved from lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`,
`go.mod`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, ...) with their edges, and from
manifests no lockfile covers. Only exact versions are analyzed: a range with no lockfile pin
(`requests>=2`, `^4.17`) is listed as not analyzed, and is `unknown` when a card names the package.
One version per package is analyzed, the one the project builds or installs:

- Go: the version minimal version selection builds (`go list -m all`); the lower versions in the
  module graph are not built and are not listed.
- Several manifests: the one nearest the project root, and at the same depth one a lockfile
  resolved before a flat one.
  A different version from another manifest (a lab's `requirements.txt` in a subfolder) is not
  merged in.
- npm: the version `package.json` declares, else the hoisted copy (`node_modules/<name>`, the one
  your code's `require` loads).

Every other version is listed as not analyzed (`version_conflict`, with the manifest it comes from
in `skipped[].manifest`), and is `unknown` for each advisory whose affected range holds it. Maven `pom.xml` and Gradle files are flat-parsed (declared, no
transitive closure) unless a `gradle.lockfile` exists.

When a single complete npm lockfile resolves a caller to a different version than a call
chain shows, the table and VEX `analysis.detail` warn about the mismatch. They show the shortest
remaining chain, or none if every reported chain conflicts. This does not prove that the nested
copy is reachable or that the analyzed copy is safe. Ambiguous bindings are not flagged.

JSON keeps the original chains. Each entry in `npm_copy_mismatches` identifies the advisory and
the conflicting hop (`from`, `to`, `locked_version`). Its zero-based indices point to
`verdicts[verdict_index].call_chains[chain_index]`. The verdict, VEX state and `--fail-on` do not
change.

Where the dependency source comes from (nothing is downloaded or run):

| Ecosystem | Source |
|-----------|--------|
| npm | `node_modules` of the project (nested, scoped, and the pnpm store) |
| Go | the module cache (`go env GOMODCACHE`), else `vendor/` |
| Python | the project's `.venv`, `venv`, `$VIRTUAL_ENV` and `--python-packages`: the `.py`/`.pyi` files each distribution's `RECORD` lists |
| Rust | `$CARGO_HOME/registry/src` (run `cargo fetch` first), else `vendor/` |
| Java | `-sources.jar` in `~/.m2/repository` (Gradle's cache and Maven settings are not read) |
| Ruby | installed gem sources under `vendor/bundle`, `.bundle`, `$GEM_HOME`, `$GEM_PATH`, `~/.gem` and `~/.local/share/gem` |
| C# (`pkg:nuget`) | unpacked C# sources under `$NUGET_SOURCES` (`<pkg>@<ver>`, `<pkg>-<ver>`, or `<pkg>/<ver>`, case-insensitive on package name); `~/.nuget/packages` holds assemblies only and is not read — use `--offline=false` to query server-mined NuGet graphs |
| C, C++ (`pkg:github`) | the copy in the project tree that `--scan-results` found (e.g. lz4 vendored under `third_party/lz4`) |

Other ecosystems (Composer, Hex, CocoaPods, ...) have no source lookup: their dependencies are `unknown`.

C and C++ components come from `--scan-results`: each `pkg:github` component the scan matched by
whole files is a copy, at the version the scan gave, rooted where the matched path inside the
component starts (one copy per purl, version and directory, from each file's primary match).
When the project itself is public, the scan's primary match of a vendored file is the project's
own repository (the component that is the primary match of the most files at the same path):
such a file goes to the later match that names the copy (its name or vendor is a directory or the
file's stem, as `ext/cpp-httplib-0.12.6/` for `yhirose/cpp-httplib`), or, without one, to the
match that ships it at the same path under a directory of the project when several files agree.
A file the project's repository itself names keeps its primary match. A file of the project's
repository that another project ships under another path, and that no copy holds, is reported on
stderr as `vendored component not attributed: <file>`: its advisories are not checked. The
project is its tree without the files of the copies; each copy is a component of its own, built
from its matched files with the C and the C++ parser, and calls link to it by symbol name (through
function-like macros one level deep). A card's target file is matched against the path the scan
matched (`oss_file_path`). The copies are always analyzed on this machine, also with
`--offline=false`: their source is the project's and is never sent. A package copied at two
versions is analyzed at the version of its largest copy (the other is not analyzed,
`version_conflict`); a copy seen only in snippets, or without a version, gets no verdict (see
"Copied code" below). A copy whose files are not in the tree is `unknown` (`dependency_without_graph`); a version the card's
classified versions do not hold is `unknown` (`affected_range_unknown`) unless a chain reaches the
flaw; an advisory the scan results (`scan --format raw`) or, with `--offline=false`, the
vulnerabilities API list for a copy, and no card covers, is `not_analyzed` (`no_card`). A card
filed under another owner of the same GitHub repository (same name, as after a rename or a
transfer: `pkg:github/lz4/lz4` for a copy matched as `pkg:github/cyan4973/lz4`) covers the copy
when the scan results or the API list its advisory, or an alias, for the copy; its verdict is
reported under the copy's purl.

**Copied code.** A snippet match does not say which release the code came from, so the version the
scan gives cannot tell whether an advisory applies. The code can: when the ruleset holds the forms of
a fix (hashes of each function before and after its fix commits, for C, C++, Go, Python, Java, JavaScript, TypeScript, Rust, Ruby and C#), the files with
snippets of that GitHub repository are compared with them on this machine. The table lists the result
under `copied code`, and JSON in `copied_code`, one entry for each component and advisory:

| `state` | Meaning |
|---------|---------|
| `vulnerable` | The copied functions are the ones from before the fix, in at least one copy when the project has several |
| `fixed` | Every copied function the fix changed has the fix |
| `partly_fixed` | Some copied functions have the fix and some do not |
| `undecided` | A function of the fix is there, but it is clearly neither version |
| `not_found` | Every copied file was compared, and none has a function the fix changed |

The files are also compared with the fixes of every other project, because a component may carry a copy
of one: zlib inside a database, cJSON inside an SDK. What has the flaw is listed as `vulnerable`, with the
project the advisory is about in `origin_purl`; `purl` stays the component the scan gives. No other state
is listed this way, and the function has to keep its name.
`severity` and `summary` are the advisory's.

An entry with a vulnerable function also says in `reachability` who calls it. The search walks back
from the function through the whole project, in the language of the file:

| `verdict` | `reason` | Meaning |
|-----------|----------|---------|
| `reachable` | | A chain of calls leads to it from an entry point of the project: `main`, or a handler a framework calls |
| `unknown` | `called_through_pointer` | A table holds the address of a function that leads to it, and who calls it through the pointer is not known |
| `unknown` | `only_from_vendored_entry` | Only entry points in a directory of other projects' code (`deps`, `third_party`, ...) lead to it, such as the example programs of a library |
| `unknown` | `project_too_large` | No entry point was found, and the project has more than 96 MB of C and C++ source: some directories of other projects were left out |
| `unknown` | `only_from_uncalled_code` | Only code nothing calls leads to it, as in a library or in the copy itself |
| `unknown` | `unresolved_dispatch` | A call on the way could not be resolved |
| `unknown` | `no_known_callers` | No call to it was found |
| `unknown` | `function_not_in_graph` | The call graph does not have it, for example because it is test code |
| `not_analyzed` | `graph_failed` | The call graph of the project could not be built |

`call_chains` holds the routes, with the source around each call. It is never `unreachable`: do not
read an undecided answer as safe.

`functions` lists where each one is (`file`, `start_line`, `end_line`, and `local_function` when the
project renamed it) and its own `state`: with several copies, a fixed one can be beside the vulnerable one. An advisory that is not listed was not compared: there are no forms for its fix, or a
file could not be read or is in another language and the others do not have its functions. Neither
that nor `not_found` means the project is safe from it: less than half of a function, or a part of the
fix that is not in a function, is not found. The table counts the `not_found` ones for each component.
None of this is counted in the summary or by `--fail-on`, and it is not in the VEX document.

### `cryptography` — `algorithms` (default), `algorithms-range`, `versions-range`, `hints`, `hints-range`

The version or range goes in `--requirement`.

```bash
scanoss-cli cryptography --purl 'pkg:github/scanoss/engine' --requirement '5.0.1' --api-key "$SCANOSS_API_KEY"
scanoss-cli cryptography algorithms-range --purl 'pkg:github/scanoss/engine' --requirement '>5.0.0' --api-key "$SCANOSS_API_KEY"
scanoss-cli cryptography hints-range --purl 'pkg:github/scanoss/engine' --requirement '>5.0.0' --api-key "$SCANOSS_API_KEY"
```

### `licenses` — `declared` (default), `attribution`, `evidence`

```bash
scanoss-cli licenses --purl 'pkg:github/scanoss/engine' --api-key "$SCANOSS_API_KEY"             # declared
scanoss-cli licenses attribution --purl 'pkg:github/scanoss/engine' --api-key "$SCANOSS_API_KEY"
scanoss-cli licenses evidence --purl 'pkg:github/scanoss/engine' --api-key "$SCANOSS_API_KEY"
```

### `geoprovenance` — `origin` (default), `countries`

```bash
scanoss-cli geoprovenance --purl 'pkg:github/scanoss/engine' --requirement '5.4.7' --api-key "$SCANOSS_API_KEY"
scanoss-cli geoprovenance countries --purl 'pkg:github/scanoss/engine' --api-key "$SCANOSS_API_KEY"
```

### `remediation`

Remediation Intelligence for exact component versions: the risk band and what limits it, any
hard stop, the advisory findings and the ranked upgrade, replace or remove actions. Each entry
echoes `purl` and `requirement` and carries the stored `version`. A miss carries no assessment:
its `status` is `ERROR` with one `severity` `error` detail naming the reason
(`COMPONENT_NOT_FOUND`, `VERSION_NOT_FOUND`, `INVALID_PURL`), and `info_code` gives the same reason
for older clients; servers that predate the per-item `status` send only `info_code`. Entries come
back in request order, the batch `status` counts the hits over every chunk, and `data_as_of` is the
oldest date among them.

```bash
scanoss-cli remediation --purl 'pkg:golang/github.com/gorilla/mux@v1.8.1' --api-key "$SCANOSS_API_KEY"
scanoss-cli remediation --purl 'pkg:npm/left-pad' --requirement '1.3.0' --api-key "$SCANOSS_API_KEY"
```

A version range is not resolved (`VERSION_NOT_FOUND`).

**Source-repository fallback.** Remediation Intelligence indexes published packages
(`pkg:pypi/requests`, Go modules by module path `pkg:golang/github.com/owner/repo`), while a scan
match is often named by its repository (`pkg:github/psf/requests`). When a repository purl has no
assessment of its own and exactly one package published from it has the requested version, the API
answers with that package's assessment: `status` `OK` with a `SOURCE_FALLBACK` detail whose
`data.served_purl` is the package, `version` the version served, and for older clients `info_code`
`WARNING` with `info_message` `Showing results for pkg:pypi/requests, published from this source
repository`. The entry still echoes the `purl` that was asked, and the batch `status` counts it as
resolved. With `--include remediation`, the raw output names the package in `alternative_purl` (and
the version in `alternative_version`), taken only from the `SOURCE_FALLBACK` detail's
`data.served_purl`; `info_message` is never parsed, so a fallback answered by a server that predates
the per-item `status` keeps its assessment but gets no `alternative_purl`:

```json
"remediation": {
  "alternative_purl": "pkg:pypi/requests",
  "alternative_version": "2.31.0",
  "info_code": "WARNING",
  "info_message": "Showing results for pkg:pypi/requests, published from this source repository",
  "risk": { "band": "watch", "...": "..." },
  "status": {
    "code": "OK",
    "details": [
      {
        "code": "SOURCE_FALLBACK",
        "data": { "served_purl": "pkg:pypi/requests" },
        "message": "Showing results for pkg:pypi/requests, published from this source repository",
        "severity": "info"
      }
    ]
  },
  "version": "2.31.0"
}
```

A repository that publishes no package with that version, or more than one, stays
`COMPONENT_NOT_FOUND`. Entries without a `SOURCE_FALLBACK` detail (including other `WARNING`
messages, such as a different version of the same component) get no `alternative_purl`.

In the SDK, `scanoss.ItemAlternative(status)` reads the source fallback, only from an `OK` status's
`SOURCE_FALLBACK` detail (`data.served_purl`); an entry without a `status` names no package.
`scanoss.ItemResolved(status, info_code)` says whether an entry carries an answer: when there is a
status, only `status.code` `OK` is resolved (`ERROR` and any other code are not, whatever
`info_code` says); `info_code` is read only for an entry without a status. Detail codes the SDK does
not know are ignored. Remediation names the package without a version, so take it from the entry's
`version`:

```go
alt, ok := scanoss.ItemAlternative(entry.Status)
if ok && alt.Version == "" && entry.Version != nil {
	alt.Version = *entry.Version
}
```

If some chunks of a batch fail while others answer, the command writes what it got, names the
components left out on stderr and exits non-zero; in the SDK, `client.Remediation.Components`
returns that answer with a `*scanoss.PartialError` (`errors.As`), whose `Purls()` are the ones
left out.

### `copyright` — `evidence` (default), `holders`

```bash
scanoss-cli copyright --purl 'pkg:github/scanoss/engine' --api-key "$SCANOSS_API_KEY"
scanoss-cli copyright holders --purl 'pkg:github/scanoss/engine' --api-key "$SCANOSS_API_KEY"
```

### `components` — `search` (default), `versions`, `releases`, `status`

`search`, `versions` and `releases` take their own flags instead of the PURL list.

```bash
# Search by vendor/component/term
scanoss-cli components --vendor scanoss --component engine --limit 20 --api-key "$SCANOSS_API_KEY"
scanoss-cli components search --search engine --purl-type github --limit 20 --offset 0 --api-key "$SCANOSS_API_KEY"

# Known versions (with licenses) for a purl
scanoss-cli components versions --purl 'pkg:github/scanoss/engine' --limit 50 --api-key "$SCANOSS_API_KEY"

# Release notes for a purl: all, a single version, or a semver range
scanoss-cli components releases --purl 'pkg:github/scanoss/engine' --api-key "$SCANOSS_API_KEY"
scanoss-cli components releases --purl 'pkg:github/scanoss/engine' --requirement '5.4.7' --api-key "$SCANOSS_API_KEY"
scanoss-cli components releases --purl 'pkg:github/scanoss/engine' --requirement '>=1.0.0, <=2.0.0' --limit 10 --offset 0 --api-key "$SCANOSS_API_KEY"

# Lifecycle status for a PURL list
scanoss-cli components status --purl 'pkg:github/scanoss/engine' --requirement '1.2.3' --api-key "$SCANOSS_API_KEY"
```

`components search` flags: `--search`, `--vendor`, `--component` (at least one),
`--purl-type` (default `github`), `--limit`, `--offset`.
`components versions` flags: `--purl`, `--limit`.
`components releases` flags: `--purl` (required), `--requirement` (an exact
version or a semver range), `--limit`, `--offset`. With no `--requirement` it
lists all releases; the flags are not mutually exclusive. When the component
exists but has no notes for the resolved version, the API returns
`RELEASE_NOTES_UNAVAILABLE` — the command prints a "no release notes available"
notice on stderr, still emits the JSON, and exits 0 (not an error).

## `scanoss.json` reference

`scanoss.json` (or `settings.json`) is auto-detected in the scan target, or passed
with `--settings`. It carries BOM context and file-skip rules.

```json
{
  "bom": {
    "include":  [{ "purl": "pkg:github/scanoss/engine" }],
    "identify": [{ "purl": "pkg:npm/vue@2.6.14", "path": "vendor/vue/" }],
    "ignore":   [{ "purl": "pkg:npm/debug" }],
    "remove":   [{ "purl": "pkg:github/scanoss/scanoss" }],
    "replace":  [{ "purl": "pkg:github/wrong/lib", "replace_with": "pkg:github/right/lib@2.1.0" }]
  },
  "settings": {
    "skip": {
      "patterns": { "scanning": ["dist/**", "**/*.min.js"] },
      "sizes":    { "scanning": [{ "patterns": ["*.bin"], "min": 0, "max": 1048576 }] }
    },
    "file_snippet": {
      "skip_headers": true,
      "skip_headers_limit": 50,
      "ranking_threshold": 5
    }
  }
}
```

- **`bom`** — applied client-side, post-scan, in the order `ignore` → `identify`
  → `remove` → `replace` (see [BOM rules](#bom-rules)). Entries are
  scoped by `purl`, `path` or both, and the most specific match wins.
  `identify`/`include` and `ignore`/`exclude` are two spellings of one rule each:
  the first is this client's, the second the published schema's, and both are
  read.
- **`settings.skip`** — keyed by operation (`scanning`, `fingerprinting`,
  `dependencies`). `patterns` are gitignore-style globs; `sizes` set per-pattern
  byte bounds (`0` disables a bound).
- **`settings.file_snippet`** — `skip_headers` and `skip_headers_limit` drop the
  leading licence header, comments and imports of each file from its fingerprint.
  `skip_headers` defaults to true; set it to `false` to fingerprint files whole.
  ⚠️ **These two override the `--skip-headers` / `--skip-headers-limit` flags**,
  not the other way round. That is the reverse of every other flag in this CLI,
  and is deliberate: it is what `scanoss.py` does, and two clients reading one
  settings file differently would be worse than the inconsistency. To let the
  flag win, remove the key from `scanoss.json`.
  `ranking_threshold` (`-1`..`10`; `-1` or `0` = off) is the same filter as
  `--ranking-threshold`, and overrides it the same way. Out-of-range values are
  clamped with a warning rather than rejected.
  In `scanoss.py` this was sent to the server, which filtered before reporting;
  here it is applied to the result, which carries every candidate match with its
  rank — same outcome, no server involvement.
  The other `file_snippet` keys (`min_snippet_hits`, `ranking_enabled`,
  `honour_file_exts`, …) tune the matching engine and are ignored here: this
  client does not forward scan settings to the server.

## Default values

| Setting | Default | Notes |
|---------|---------|-------|
| `--api-url` | `https://api.scanoss.com` | Default endpoint requires `--api-key` |
| `--threads` (scan/wfp) | `10` | Fingerprint workers |
| `--format` | `raw` | `raw` / `spdx` / `cyclonedx` |
| `--chunk-size` (scan) | `1048576` | WFP upload block size (bytes) |
| `--poll-interval` (scan) | `2s` | Scan status poll cadence |
| `--max-components` (scan) | unset | Not sent; the server's default applies |
| `--classify-snippets` (scan) | `false` | No snippet match is scored; no file contents are fetched |
| `--classify-threshold` (scan) | `0.7` | Strictly between 0 and 1; needs `--classify-snippets` |
| `--classify-filter` (scan) | `false` | Nothing is removed; needs `--classify-snippets` |
| `--min-size` / `--max-size` | `0` / `0` | Literal minimum; `0` max means unlimited |
| `--chunk-size` (decoration) | `10` | PURLs per request |
| `--workers` (decoration) | `5` | Max concurrent requests |
| `--depth` / `--limit` (deps) | `10` / `10` | Transitive only |
| `--ruleset` (ai-usage) | `ai@latest` | Needs an API key |
| `--reachability` | `true` (ai-usage) / `false` (scan) | Call-graph walk per finding |
| `--max-stale-age` (ai-usage, scan) | `30d` | At most `90d`; `0` never uses an expired cached ruleset |

## Go SDK

Everything above is also available as a Go SDK (`pkg/scanoss`). See the
[README](README.md#go-sdk--decoration-pipeline) for the decoration pipeline,
per-service progress, and scanning from Go.

```go
client, err := scanoss.New(scanoss.Config{APIKey: os.Getenv("SCANOSS_API_KEY")})
result, err := client.Scan.Folder(ctx, "./my-project")

res, err := client.Vulnerabilities.Components(ctx, scanoss.Components("pkg:github/scanoss/engine"))
```
