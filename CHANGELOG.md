# Changelog — SCANOSS CLI

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.40.0] - 2026-12-30

### Changed

- `ai-usage` reads MCP client configs with the Reach config reader. A config over 4 MiB, or with data
  after its JSON value, is now skipped with a warning. An MCP config named on its own, such as
  `.mcp.json`, is read when given as the scanned path.

## [0.39.1] - 2026-12-25

### Fixed

- `vulnerabilities reach --scan-results`: a project with several copies of the same code, one of them
  with the flaw, is `vulnerable` in `copied_code`. A fixed copy beside it made the answer
  `partly_fixed`, or left it out when the code came from another project. `functions` keeps the `state`
  of each copy, and the table shows the vulnerable ones.

## [0.39.0] - 2026-12-24

### Added

- `vulnerabilities reach --scan-results` looks for who calls the vulnerable code copied into the
  project. Every `copied_code` entry with a vulnerable function has a `reachability`: `reachable`
  with the `call_chains` when a route leads to it from an entry point of the project, else `unknown`
  with the reason. It is never `unreachable`. An entry point in a directory of other projects' code,
  such as a library's example program, is not one of the project. The table shows the first route.
- Copied code is compared with the fixes in Python, Java, JavaScript, TypeScript, Rust, Ruby and C#
  too, not only in C, C++ and Go. Minified JavaScript is not compared. It needs a ruleset that holds
  the forms of those fixes.
- `vulnerabilities reach` knows the entry points of more than 200 more frameworks, in Go, Rust, C,
  C++, Node.js, Python, Java and C#. A Java `equals`, `toString` or `close` that overrides the JDK's
  is no longer one (reach v0.86.0).

### Fixed

- Code copied into `vendor`, `third_party` and other directories the call graph leaves out by default
  is in the graph that looks for its callers.
- A function of a few tokens, such as a getter, no longer says that code comes from another project.
- Forms this release cannot read give one warning, not one for each file.

## [0.38.0] - 2026-12-24

### Added

- `copied_code` of `vulnerabilities reach --scan-results` also finds the vulnerable code of a
  project that another one carries: the copied files are compared with the fixes of every project,
  not only of the component the scan attributes them to. Such an answer has `origin_purl`, the
  project the advisory is about, and `state` is always `vulnerable`.
- Each `copied_code` entry has the `severity` and the `summary` of its advisory.

## [0.37.0] - 2026-12-24

### Added

- `copied_code` of `vulnerabilities reach --scan-results` has a new `state`, `not_found`: every file
  copied from the component was compared, and none has a function the fix changed. The table counts
  them for each component. It is not given when a matched file could not be read or is in another
  language.

## [0.36.0] - 2026-12-24

### Added

- `vulnerabilities reach --scan-results` says whether code copied into the project has the
  vulnerable code of an advisory or its fix, for C, C++ and Go components the scan found only in
  snippets. The result is in `copied_code` (JSON) and in the table. It does not change the verdicts,
  the summary, the VEX document or `--fail-on`. It needs a ruleset that holds the forms of the fixes.

## [0.35.0] - 2026-12-23

### Changed

- `vulnerabilities reach --offline=false` sends only what the API reads of the project's call
  graph. The request no longer carries the source lines of the calls, and is 2.5 to 4 times
  smaller on two large projects (178 MB to 41 MB, 64 MB to 25 MB). The verdicts do not change. A request over 8 MiB is sent
  with `Content-Encoding: gzip` (41 MB becomes 4.3 MB), so it passes the size limit of a gateway in
  front of the API; an API that does not take gzip gets it uncompressed, as before.

## [0.34.0] - 2026-12-23

### Added

- `scan --obfuscate` keeps file paths, filenames and sizes out of the fingerprints
  sent to the API: each `file=` line is uploaded under an opaque id that keeps only
  the extension (`0.c`, `1.h`, …) with a zeroed size. The id-to-path map stays on the
  machine and is never uploaded; the results, SBOMs and reports show the real paths,
  the same as a scan without the flag. `wfp --obfuscate` (requires `-o`) and
  `scan --obfuscate --save-wfp` write the map next to the WFP as `<file>.map.json`,
  and `scan wfp --path-map <file>` restores the real paths of an obfuscated WFP.
  Declared-dependency resolution reads manifests locally and sends no path, so it is
  unaffected. See [Obfuscating paths](CLIENT_HELP.md#obfuscating-paths---obfuscate).

### Changed

- Update `github.com/scanoss/reach` to v0.84.2, collapsing high-fan-out
  interface and abstract dispatch in call graphs and fragment stitching to cut
  peak memory usage and build time on large packages.

## [0.33.0] - 2026-12-22

### Added

- **Per-item status in remediation answers.** Each entry of
  `/v3/remediation/intelligence` can carry `status`: `code` `OK` or `ERROR`, with `details`. When
  it does, the SDK reads only the status: the merged batch `status` counts an entry as resolved
  when its `status.code` is `OK` (`ERROR` or any other code is not resolved, whatever `info_code`
  says), and a source fallback names its package from the `SOURCE_FALLBACK` detail's
  `data.served_purl` (raw `remediation.alternative_purl` / `alternative_version`). Detail codes the
  SDK does not know are ignored. With `--include remediation` the raw output keeps the entry's
  `status` as the API sends it. In the SDK, `scanoss.ItemResolved(status, info_code)` and
  `scanoss.ItemAlternative(status)`.

### Changed

- **Breaking:** the served package of a source fallback comes only from the per-item `status`
  (`scanoss.ItemAlternative(status *scanossapi.ItemStatus) (Alternative, bool)`, a new function
  whose signature is final); `info_message` is never parsed. A remediation fallback answered by a
  server that predates the per-item `status` keeps its assessment and still counts as resolved
  (by its `info_code`), but names no package: no `alternative_purl` / `alternative_version` in the
  raw output. Use a SCANOSS API release that sends `status` on remediation answers (scanoss.api
  v0.77.0 or later).

### Removed

- **Breaking (SDK):** `scanoss.AlternativeFrom(info_code, info_message)` and the parsing of the
  source-fallback text in `info_message`. For remediation answers use
  `scanoss.ItemAlternative(entry.Status)`. The other endpoints (licenses, crypto, copyright,
  components, geo) have no replacement until their answers carry `status`: their source
  fallbacks are no longer named by the SDK.

## [0.32.2] - 2026-12-16

### Fixed

- `ai-usage` no longer copies credentials from code or MCP configs into its reports. An
  MCP server URL keeps only known path words (`/mcp`, `/sse`, ...) and shows the rest as
  `***`; source expressions are reported only when they just say where a value comes from.

## [0.32.1] - 2026-12-16

### Fixed

- `ai-usage` reports again where an MCP launch command comes from when the code
  reads it from a variable or a config key (`os.environ["MCP_COMMAND"]`). Any
  other command expression with a string literal is still left out.

## [0.32.0] - 2026-12-16

### Added

- `ai-usage` reports MCP servers launched or defined in code, one finding per
  server, with the same package and verdict as one in `.mcp.json`. A value the
  code does not fix is reported as an expression, never guessed.

### Fixed

- The AI-BOM gives each MCP server found in code its own CycloneDX component,
  named and identified by its launch data. They were merged into one nameless
  component.

### Changed

- AI-BOM MCP servers carry new `scanoss:ai:mcp:*` properties (`api`, `role`,
  `url`, `verdict_ids`, `placeholder`, `<field>_expr`). Servers from `.mcp.json`
  follow the same identity rule, so two of one name with different launch data
  now get `mcp:<name>` and `mcp:<name>-2`.

## [0.31.4] - 2026-12-16

### Changed

- `--classify-snippets` docs and flag help: `/v3/file-contents/` is public on
  `api.scanoss.com` and needs no API key.
- When the server refuses file contents (401/403), the summary no longer blames the
  API key: it says the server may need one or keep the endpoint private.

## [0.31.3] - 2026-12-15

### Changed

- `vulnerabilities reach` skips unrelated language directories before decoding rules.

## [0.31.2] - 2026-12-15

### Changed

- `vulnerabilities reach` loads rules faster with reach v0.80.2 by skipping
  unnecessary YAML type checks for text and dotted package versions.

## [0.31.1] - 2026-12-14

### Changed

- `vulnerabilities reach` loads independent YAML rules in parallel with
  reach v0.80.1. Rule order and error reporting stay the same.
- Set `SCANOSS_REACH_TIMINGS=1` to report stage durations in milliseconds
  on stderr. The JSON report stays unchanged.

## [0.31.0] - 2026-12-14

### Added

- **Remediation Intelligence.** `scanoss-cli remediation --purl <purl@version>` queries
  `/v3/remediation/intelligence`: for each component version, its risk band and what limits it,
  any hard stop, the advisory findings and the ranked upgrade, replace or remove actions. The SDK
  has it as `client.Remediation.Components` and `client.Remediation.Component`. Entries come back
  in request order across chunks, `status` counts the hits of the whole query and `data_as_of`
  is the oldest date among them, as the API gives them for one request.
- **`--include remediation`** on `scan`, `scan wfp`, `results` and `enrich` attaches each
  component's answer as `remediation` in the raw output, raw schema 2.3. CycloneDX and SPDX skip
  it with a notice. A component without a version comes back `INVALID_PURL`.
- **Source-repository fallback.** A repository purl with no assessment of its own
  (`pkg:github/psf/requests@v2.31.0`) is answered by the API with the package published from it,
  `info_code` `WARNING`. The raw output names that package in `remediation.alternative_purl` and
  `remediation.alternative_version`, and the merged `status` counts the answer as resolved, as the
  API does. In the SDK, `scanoss.AlternativeFrom(info_code, info_message)` tells such an answer
  (from any endpoint) from the other WARNINGs; the remediation message names the package without
  a version, which is the entry's `version`.
- **Partial batches are reported.** When some chunks of a `client.Remediation.Components` query
  fail and others answer, the answer comes back with a `*scanoss.PartialError` naming the
  components left out (check it with `errors.As`), and `status` counts them as unresolved. The
  `remediation` command writes that answer and exits non-zero, naming them on stderr.
- `vulnerabilities reach` now supports Ruby (`pkg:gem/`, resolving local gem sources from
  `vendor/bundle`, `$GEM_HOME`, `$GEM_PATH` and `~/.gem`) and C# (`pkg:nuget/`, via server-mined
  graphs in online mode or `$NUGET_SOURCES` offline), adopting `reach v0.80.0` with RubyGems
  and NuGet version-range comparators and Ruby cross-component stitch fixes. A Ruby path that
  depends on a call resolving to several methods is `unknown` (`ambiguous_dispatch`), not
  `reachable`.
- `binary scan` now adopts `binscan v0.2.7`, generating code signatures for ELF AArch64,
  Windows PE x86-64 (`.pdata` plus sparse-`.pdata` gap recovery), and macOS Mach-O x86-64/arm64
  (`LC_FUNCTION_STARTS`, including `ld64` zero-byte alignment padding handling) in addition to
  ELF x86-64, with zero-allocation table window hashing.
- `binary scan` now extracts exact local package metadata from Rust binaries (Cargo registry
  paths), Java archives (`.jar`, `.war`, `.ear`, including nested JARs via Maven
  `pom.properties`), Electron `.asar` archives (`node_modules/*/package.json`), and
  PyInstaller executables (`dist-info`/`egg-info` metadata plus embedded native libraries).
  Pass `--include-metadata-crypto` together with `--crypto-reachability` to opt into sending
  exact local metadata PURLs (including Go build info) for crypto reachability lookups; by
  default local metadata stays on the machine.
- `binary scan` now fingerprints directory/image files in parallel and runs API identification
  batches concurrently (up to 4 in flight) with deterministic output order.
- `binary scan --crypto-reachability` sends confirmed component PURLs and versions to the
  configured API and adds direct and transitive crypto findings and component-level call
  chains to JSON. Incomplete lookups preserve the report and return exit code 1. The default
  scan and CycloneDX output are unchanged.

### Fixed

- `vulnerabilities reach --offline=false --no-offline-fallback` keeps version exclusions
  when the API returns no advisories and no graph. Replies for a different version no longer
  supply verdicts for the requested dependency.
- `vulnerabilities reach` now follows JavaScript method calls on instances stored
  in fields of objects returned by local factories. Offline analysis could
  previously report a reachable function as `unreachable`.
- `vulnerabilities reach` warns when a call chain contradicts an npm lockfile. Table and VEX
  no longer show such a chain as evidence. JSON retains the raw chains and identifies conflicts
  in `npm_copy_mismatches`. Verdicts and `--fail-on` are unchanged.

- `binary scan` now sends the library version from a standalone libssh2 banner
  such as `SSH-2.0-libssh2_1.11.1` as a version hint.
- `binary scan` now sends opaque file IDs instead of paths. Requests still include hashes and
  candidate version tokens in plain text. The command rejects missing, duplicate or unknown
  response IDs rather than producing a misleading report.
- `binary scan` preserves patch letters in version hints such as `1.1.1w` and skips long
  dotted identifiers, partial versions and conflicting hints for the same prefix.
- `binary scan` now reads ELF strings only from data sections. Symbol names from the
  dynamic string table no longer contribute to matches.

### Changed

- Hide the experimental `binary` command (`Hidden: true`) from `scanoss-cli --help` and shell
  completion until binary scanning is generally available in production; `scanoss-cli binary scan`
  remains directly invokable for UAT and scripts.
- `vulnerabilities reach` now uses reach v0.77.0 locally. A missing caller graph
  that could hide a path yields `unknown` instead of `unreachable`. npm cards can
  check a boolean option in a direct object literal with `arg_value.property`
  and a positional `index`.
- `vulnerabilities reach` now says when only triggers are known to be reachable, not the
  root cause. This note appears in the table and CycloneDX VEX detail. JSON verdicts and
  `--fail-on` thresholds are unchanged.
- `binary scan` keeps `version_from`, `version_strings` and `table_windows` in JSON evidence.
  CycloneDX occurrences carry per-file results in `additionalContext` as JSON, including any
  truncation flag. Component properties now show only shared values. `scanoss:evidence` includes
  the two new counts and `scanoss:version_from` identifies the version rule when available.
- `vulnerabilities reach --format cyclonedx-vex` now reports `reachable` and `unreachable` as
  `in_triage` rather than `exploitable` and `not_affected`. Use `scanoss:reachability` for the
  original verdict. This does not change `--fail-on`.
- `github.com/scanoss/scanoss.api-sdk` v0.31.0 → v0.73.6, which carries the Remediation
  Intelligence types.

## [0.30.0] - 2026-12-11

### Changed

- `vulnerabilities reach --format json`: a verdict whose card vuln_rules parked now has
  reason `card_parked` instead of `no_sink`, and the report lists those verdicts in `parked_cards`
  with the gate's `park_reason` (`targets_not_in_fix`, `unadjudicated_flagged`, ...) when the card
  says it. Until now only the table told a parked card apart, so tools reading JSON (Earnie) said
  the advisory was not callable at function level. A card with no sink that is not parked keeps
  `no_sink`.

## [0.29.0] - 2026-12-11

### Added

- `ai-usage` reads `scanoss-cards/4` rulesets: a `prompt_flow` finding now carries the route a
  model's output takes across files to the sink (`flow`), with its `source`, `sink`, provider and
  model. Rulesets without flow cards are scanned and reported as before.
- `ai-usage` skips a rule card it cannot read with a warning naming the rule, file and reason,
  instead of failing, and counts it in the report's `rules[].skipped_cards`; the other cards still run.
- `ai-usage -f cyclonedx`: each `prompt_flow` finding with a route adds a `scanoss:ai:flow` property
  after its location, from the source call to the sink.
- `ai-usage` types calls through the Python clients of groq, together, ollama, cohere and
  google-generativeai (`Groq().chat.completions.create(...)`), so rule cards for these SDKs match them.

## [0.28.0] - 2026-12-11

### Added

- `vulnerabilities reach --offline=false`: a dependency the SCANOSS API answers `graph_stale` (it
  holds a graph for it, but one mined by an older analyzer than it answers from; scanoss.api
  `min_graph_algo`) is analyzed on this machine, like one it has no graph for. With
  `--no-offline-fallback` its advisories stay `unknown`, reason `graph_stale`, and the table says
  "graph outdated on server" with the stored and the minimum graph algorithm.

### Changed

- `vulnerabilities reach` table: the REASON column is now WHY, a sentence for every verdict (the
  function a reachable chain ends at, why a verdict is unknown, followed by its code). A card that
  vuln_rules parked shows "card parked (low confidence)" instead of a bare `no_sink`. Above 15
  undecided verdicts (unknown, not_analyzed), the table counts them by reason; `--all` lists every
  row. A legend explains the verdicts. JSON and SARIF output are unchanged.
- `vulnerabilities reach` says which vulnerability cards it used: stderr names the release and,
  for a cached copy, its age (`vuln-cards v0.1.54, cached 38m ago`); the JSON report's
  `vuln_rules_version` (and the VEX property) is now also set offline. `--no-cache` downloads the
  cards again. A cached `latest` is rechecked after an hour instead of 24 hours: a release lookup,
  and a download only when a newer release is out. Other rulesets (`ai-usage`) keep 24 hours.

### Fixed

- `vulnerabilities reach` (reach v0.75.0): fewer false `unreachable` verdicts.
  - npm: a package that defines its exports in a loop of getters (body-parser 1.0-1.11) exposes
    each file as its own export, and a function used as a namespace (lodash `runInContext`) no
    longer reaches every function on it (`graph-algo-node-22`).
  - Python: the `if __name__ == "__main__":` body is an entry point of its own, and reading a
    property calls its getter (`graph-algo-py-47`).
  - C: a function that reads a file-scope table of function pointers references every function
    the table names (`graph-algo-c-6`). C++: a file whose `#if` blocks split a statement is parsed
    again (`graph-algo-cpp-10`). A C/C++ card's `file:` is a hint, not a filter.
  - Rust: async clients reach their connection code (Future/Stream `poll`), and builder chains
    such as `Client::builder().x().build()` are typed from the dependency's return types
    (`graph-algo-rs-16`).
  - Java and Python frameworks: code a framework runs once the application starts it (Spring Boot
    embedded servers and metrics filters, aiohttp static files) is an entry point.
  Local analysis takes these fixes right away. Graphs the server mined at the older ids are stale
  until they are mined again.

- `vulnerabilities reach --scan-results`: a header-only C++ component (cpp-httplib's `httplib.h`)
  is read with the C++ parser. A copy with only `.h` files went to the C parser, which drops
  namespaces, classes and inline members, so every target of its cards was unresolved. A `.h` is C++
  when it opens a namespace or class body, declares a template or includes a C++ standard header.

- `vulnerabilities reach --scan-results`: a C or C++ component vendored in a public project is now
  found. The KB names the project's own repository as the top match of the files it vendors, so
  sbitx (mongoose) and eml2sql (cpp-httplib) got no verdict and no message. Such a file is now
  attributed to the later match that names the copy: the component whose layout lines up under a
  directory of the project, or whose name is that directory's. The files under one directory form
  one copy, at the version most of them have. A file that looks vendored but that no match
  attributes is reported on stderr as `vendored component not attributed`.
- `vulnerabilities reach --scan-results`: a copy's `unreachable` verdict becomes `unknown`
  (`defined_in_project`) when the project's own code, outside the copies, defines one of the
  advisory's target functions. sbitx compiles its top-level `mongoose.c`, which the scan attributes
  to sbitx, while the copy the scan found is mongoose's `web/src` tree: its targets were not reached
  only because the project calls its own definitions.

- Rulesets (`vulnerabilities reach`, crypto rules): the UAT API's lease signing key (`uat-2026-11`)
  is built in, trusted only when `--api-url` is `uat.scanoss.com`. Before, every run against UAT
  failed with exit code 3 unless `SCANOSS_RULESET_PUBKEYS` was set. Other hosts trust only the
  production key, as before. A lease signed by a key the CLI does not trust now says how to trust
  it: `set SCANOSS_RULESET_PUBKEYS=<key id>:<base64 public key>`.

## [0.27.5] - 2026-12-11

### Fixed

- `vulnerabilities reach` analyzes the dependency version the project actually builds or installs.
  Before, versions were compared as strings and the lowest one was kept.
  - Go: the version minimal version selection builds (`go list -m all`). Before, it was the oldest
    version in `go mod graph`, and the built one was reported `unknown/version_conflict`, 600+ rows
    per project. Lower versions are not built, so they are no longer reported at all.
  - Python: the versions of the manifest the project installs (the one nearest the project root,
    and at the same depth a lockfile before a flat manifest). Other manifests, such as a lab's `requirements.txt` in a subfolder,
    are no longer merged in: their different versions are reported `version_conflict` with the
    manifest named (`skipped[].manifest`, and "from <manifest>" in the table).
  - npm: the hoisted copy, the one the project's own `require` loads. The resolved graph now marks
    it (`hoisted` on a package-lock root, only for a package installed at several versions).
    The nested copies stay `version_conflict`, also when they come from
    `node_modules/.package-lock.json` without a lockfile (before, those were dropped silently).
  - A `version_conflict` row is now produced only for advisories whose affected range holds that
    version.
  Verdicts are computed on this machine, so the server's graphs need no re-mine and no graph-algo
  bump.

## [0.27.4] - 2026-12-11

### Fixed

- `vulnerabilities reach` (reach v0.74.1): when a call chain reaches an advisory's target but the
  card's conditions are decided not met, the verdict is now `conditional` (reason `conditions_not_met`,
  VEX `in_triage`) instead of `unreachable`. A narrow card condition, or an argument read wrong, can
  no longer clear an advisory. `unreachable` now means no target is reached. Verdicts are computed on
  this machine, so the server's graphs need no re-mine.

## [0.27.3] - 2026-12-11

### Fixed

- `vulnerabilities reach` (reach v0.73.0): an npm package whose `main` points at a built bundle
  (`dist/`, as in axios 1.x) is analyzed from its sources (`lib/`). Before, the bundle was skipped as
  built output and taken as the entry anyway, so `require('axios')` and `import axios from 'axios'`
  linked nothing and axios advisories (GHSA-jqh4, GHSA-xj6q) read `unreachable`. Graphs the server
  mined before this fix (`graph-algo-node-20`) are replaced when they are mined again (`node-21`).
- Builds with Go 1.27.5, up from 1.27.4: fixes standard-library advisories in `net/http` and
  `encoding/json` (GO-2026-7038), and with golang.org/x/net v0.64.0, up from v0.61.0 (GO-2026-7051).

## [0.27.2] - 2026-12-10

### Fixed

- `vulnerabilities reach` (reach v0.72.0): a C++ function handed to a constructor is reachable from
  where it is handed out. `new Task(read_func, arg)`, `new Task{read_func, arg}`, `Task{read_func,
  arg}` and `Task t(read_func, arg)` gave `read_func` no caller, so a handler a thread pool runs read
  a definite `unreachable` (ehttp 1.0.6, CVE-2023-52266). C/C++ is analyzed on this machine, so the
  fix needs no server-side change.

## [0.27.1] - 2026-12-10

### Fixed

- `vulnerabilities reach` (reach v0.71.0): a C or C++ call through an object-like alias macro
  (`#define ivd_api_function isvcd_api_function`, then `ivd_api_function(...)`) now links to the
  macro's target. Before, the call linked nothing and the target read unreachable.
- `vulnerabilities reach` (reach v0.71.0): the conditions of a C or C++ card (`call_present`,
  `arg_value`) find their functions by link name. Before, none of them resolved, so a conditional
  C or C++ advisory never had its conditions decided.

## [0.27.0] - 2026-12-10

### Added

- `binary scan` reads Windows PE (`.exe`, `.dll`) and macOS Mach-O files, universal ones included,
  and sends their string hashes, version strings and table hashes, computed from the data
  sections with the same rules as for ELF, so a library built for Windows or macOS is identified
  from the strings it shares with its Linux build. Their code is not signed (code signatures stay
  x86-64 ELF). Before, these files were skipped.
- `vulnerabilities reach`: a C or C++ copy named after a GitHub repository's old owner takes the
  cards of its current name (and the reverse). When the scan names `pkg:github/cyan4973/lz4`, the
  card sits under `pkg:github/lz4/lz4`, and the scan results or the vulnerabilities API list the
  card's advisory (or an alias) for the copy, the card is analyzed as the copy's own. Only a card
  of the same type and name under another owner is taken, so an advisory that covers several
  packages never lends one package's targets to another. Before, such an advisory was reported
  `not_analyzed` (`no_card`).

### Changed

- `ai-usage` sends `User-Agent: scanoss.go/<version>` when it lists, resolves and downloads
  rulesets, so the API can hold back a ruleset this version cannot read.

### Fixed

- `binary scan`: code in libraries built with `-fno-plt` (Alpine and other distributions) now
  matches the mined signatures. A call through the GOT now hashes the same as a call through the PLT, so
  these libraries are no longer missed. Code built with a PLT hashes as before.
- `vulnerabilities reach --scan-results`: an empty scan result (`{}`) reads as an empty inventory.
  A scan that sends no file to SCANOSS (every file cached, or the OSS scan skipped) is stored as
  `{}`, and the command failed with "not a SCANOSS scan result", so no ecosystem was analyzed.

## [0.26.0] - 2026-12-10

### Added

- `vulnerabilities reach --scan-results <file>`: reads a SCANOSS scan result of the project (the
  v3 JSON, its scan envelope, or `scan --format raw`) and lists the components copied into the
  project tree: one copy per purl, version and directory, from each file's primary match, rooted
  where the matched path inside the component starts (e.g. `third_party/lz4`). A component seen
  only in snippets, or without a version, is flagged instead. The copies are listed (`--verbose`
  shows each).
- `vulnerabilities reach` analyzes the C and C++ components `--scan-results` finds copied into the
  project tree (`pkg:github` purls, the new native group): the project is parsed without the
  copies' files, each copy is a component built from its matched files with the C and C++ parsers,
  and the stitch links calls to it by symbol name, through one level of function-like macros, with
  card targets matched against the files' upstream paths (`oss_file_path`). The copies stay on this
  machine in online mode. An advisory the scan results (raw) or the vulnerabilities API list for a
  copy with no card is `not_analyzed` (`no_card`); a version outside the card's classified
  versions is `unknown` (`affected_range_unknown`) unless reached; a copy whose files are not in the
  tree is `unknown` (`dependency_without_graph`). Other ecosystems and their output are unchanged.

### Changed

- reach v0.68.0: the C/C++ native link pass (symbol names, macros, address-taken functions, C++
  usings, overloads, virtual dispatch and destructors), upstream path matching, and the Node, Go
  and standard library precision fixes.
- reach v0.69.0: a C++ call on a vendored class written through a `using`, a namespace, a type alias
  or a typedef now links to the class's overrides; a receiver no name resolves reads `unknown`
  (`ambiguous_symbol`), never unreachable. C++ graphs move to graph-algo-cpp-8.

### Fixed

- `binary scan`: a file with more than 500000 hashes is now truncated keeping version strings, then
  code signatures, then strings, then tables. It used to keep tables before strings, which dropped
  every string hash of a large binary (ffmpeg, cargo, litestream, libvlc). The truncation warning
  now says how many code signatures, strings and tables were dropped.

## [0.25.0] - 2026-12-09

### Added

- `vulnerabilities reach --format json`: each call-chain frame now carries the call it makes into
  the next frame, as crypto chains do: `call_site_line`, `parameters`, `argument_expression`,
  `resolved_value`, and the card conditions judged on that call (`conditions`: the value passed,
  e.g. PyYAML's `Loader=yaml.FullLoader`, and its outcome). Every frame also gets `excerpt`, a
  few lines of source around that call, read from the project and from the dependency sources
  found on this machine (node_modules, the virtual environment, the Go module cache, the local
  Maven repository; nothing is downloaded), for chains the SCANOSS API answered too; otherwise
  `excerpt_unavailable` says why. Chains carry `root_kind`. All fields are additive.

### Changed

- Links reach v0.64.0, which includes reach v0.63.0: Go files a `//go:build` line excludes are
  skipped, C/C++ `#if` bodies are all reached, Java inherited constants and implicit `java.lang`
  types resolve. Local graphs are now `graph-algo-go-21`, `graph-algo-c-4`, `graph-algo-cpp-5`
  and `graph-algo-47`.

## [0.24.0] - 2026-12-09

### Added

- `binary scan` takes a container image reference and pulls it from its registry, so an image
  that was never pulled locally can be scanned: `binary scan ghcr.io/owner/image:tag`,
  `binary scan docker://nginx:latest`, `binary scan nginx@sha256:<digest>`. An existing local
  path still wins over a reference of the same name, and only a missing argument that is plainly
  an image (a `docker://` or `oci://` prefix, a tag or a digest) is pulled: a missing path such
  as `build/server` or `./build/server` still fails as before, with no registry request. The pull
  goes to the registry only, with the credentials of the Docker config and credential helpers,
  through `--proxy` and `--ca-cert` (`--ignore-cert-errors` stays with the SCANOSS API: the
  registry's certificate is always verified); only hashes are sent to the SCANOSS API, as before.
- `binary scan --platform` (default `linux/amd64`) picks the image of a multi-platform
  reference; when the index has no such platform the error lists the platforms it has.

## [0.23.5] - 2026-12-09

### Fixed

- `vulnerabilities reach` (npm): an express app that only routes with `app.get(...)` and reads
  `req.query` now reaches qs through express's query middleware, so qs no longer reads
  `unreachable`. Objects named through assignment chains (`var app = exports = module.exports`),
  `this` in functions written through a computed key (`app[method] = function`), and mixins
  (merge-descriptors, utils-merge, setprototypeof, object-assign, `Object.assign`,
  `Object.setPrototypeOf`) now resolve. Links reach v0.62.0. npm graphs are now
  `graph-algo-node-19`; a stored npm graph from an earlier version is stale and is re-mined.

## [0.23.4] - 2026-12-09

### Fixed

- `vulnerabilities reach` (npm): an app that reaches `qs.parse` through express and body-parser
  (`express.urlencoded()`, `bodyParser.urlencoded()`, `bodyParser()`) no longer reads qs
  `unreachable`. A local keeps a known value when another path leaves it unknown, a computed
  getter export resolves to what its factory returns, depd / `util.deprecate` wrappers resolve
  to the wrapped function, foreign and whole re-exports are listed as exports, and an unresolved
  call into a dependency reads `unknown` instead of `unreachable`. Links reach v0.61.0. npm
  graphs are now `graph-algo-node-18`; a stored npm graph from an earlier version is stale and
  is re-mined.

## [0.23.3] - 2026-12-09

### Fixed

- `vulnerabilities reach` (Go): three paths a program runs now have their edge, so what only they
  reach no longer reads unreachable: a dependency package's initializers (`func init()` and
  package variable initializers) run when the application uses the package (cosmossdk.io/math
  GO-2024-3279); a function or method value passed to any call reaches the function
  (gnark GO-2023-2333); a local copied from a package variable, a call on a package variable and
  a local bound from named results are typed (fulcio GO-2026-4311). Links reach v0.60.1. Go
  graphs are now `graph-algo-go-20`; a stored Go graph from an earlier version is stale and is
  re-mined. On the 200-advisory oracle false negatives drop from 69 to 50, none new.

## [0.23.2] - 2026-12-08

### Fixed

- `vulnerabilities reach --offline=false` sends the advisories the API's vulnerability service
  lists for the pinned dependencies as `known_advisories`, so the server can answer the ones no
  card covers `not_analyzed` / `no_card` and record them as demand for a card. Before, the field
  was never filled and an advisory without a card (Log4Shell on log4j-core, say) was invisible
  to the server. The lookup is one more request, to `/v3/vulnerabilities/vulnerabilities`; when
  it fails the run warns and goes on without. The offline mode and the output are unchanged.

## [0.23.1] - 2026-12-08

### Fixed

- `vulnerabilities reach` (JavaScript): a function handed over through an array literal, or stored
  on an object that a host method call then triggers, now has its edge, so the axios GHSA-cph5
  false negative reads reachable. Links reach v0.59.1. A stored npm graph from an earlier
  version is stale and is re-mined.

## [0.23.0] - 2026-12-08

### Fixed

- `vulnerabilities reach` downloads `vuln-cards@latest` by default, the name the API serves the
  vulnerability ruleset under. The old default, `vulnerabilities@latest`, does not exist.

### Added

- `binary scan <file|dir|image.tar>`: identifies the open source components inside ELF binaries. Each
  file (a directory is searched recursively; a container image tarball is read layer by layer)
  is reduced on the machine to code-signature, string and constant-table hashes, which are the
  only thing sent to the SCANOSS API (`POST /v3/binaries/identify`, in batches set by
  `--batch-size`). Output is JSON (`--format json`, the default) with the components per file
  plus the identity the binary states about itself (Go build info), read locally, or a
  CycloneDX 1.6 BOM (`--format cyclonedx`) with the files as evidence occurrences; a component
  whose version the evidence does not single out has no version and lists the candidates in the
  `scanoss:candidate_versions` property. It also sends `version_strings` (the hash of a literal
  and the version number printed after it, such as "OpenSSL 3.0.13"), and a file with more than
  500000 hashes is sent truncated (code signatures, then tables, then strings) with a warning and
  `"truncated": true` in the output.
- `vulnerabilities reach --offline=false`: the online mode. The pinned dependencies and the call
  sites of the project (never the source files) are posted to
  `/v3/vulnerabilities/reachability/application` with the API URL, key, proxy and CA settings the
  other commands use; the verdicts of every dependency the server answers are taken as they come,
  and the ones it holds no data for are decided on the machine, building graphs only for them and
  for the dependencies that lead to them. `--no-offline-fallback` leaves them `unknown` instead.
  The summary counts the merged verdicts and the server's `vuln_rules_version` is recorded in the
  JSON report and the VEX document. `--offline` stays the default until the endpoint is in
  production.
- `vulnerabilities reach` downloads the vulnerability ruleset the API now serves
  (`--ruleset`, default `vulnerabilities@latest`, needs an API key) when no `--rules-dir` is given.
  Before, the flag failed as not served.
- Link reach v0.53.0.

- `--toolchain maven`: `pom.xml` is resolved with `mvn dependency:tree`, which gives the
  transitive dependencies a `pom.xml` only declares. Like `go` for `go.mod`, it is on by default
  when `mvn` is on PATH, in `scan --include deps`, `dependencies --extract-local` and
  `vulnerabilities reach`. `--toolchain none` turns every tool off.
- `vulnerabilities reach` takes `--toolchain` and uses the same defaults. Before, it read
  lockfiles and manifests only, so a Maven project without a lockfile analyzed its direct
  dependencies alone: vertx-core, which vertx-web pulls in, was never looked at.
  The Go standard library that the go toolchain declares (`go1.x`) is matched at `1.x`, the
  version advisories name.
- `vulnerabilities reach` takes a Python project's transitive dependencies from its virtual
  environment when no lockfile resolves them: every installed distribution the declared ones
  require (Requires-Dist), at its installed version. A declared range takes the installed
  version. Before, a `requirements.txt` project analyzed only what it listed: requests'
  urllib3, idna, certifi and charset-normalizer were never looked at.
- `vulnerabilities reach` reads an npm project without a lockfile from
  `node_modules/.package-lock.json`, the record npm 7 and later keep of an install: the
  installed versions, their edges, no dev dependencies. Before, every `package.json` range was
  listed as not analyzed.

### Changed

- Linked reach v0.52.0 for `vulnerabilities reach`:
  - A card target naming an inherited method resolves to the base class that
    defines it, such as requests' `Session.rebuild_proxies`.
  - A dependency that no code calls into is `unreachable` with reason
    `dependency_not_entered`, also when its card is partial.

### Fixed

- `vulnerabilities reach` builds each dependency's call graph with the
  dependency as the project of its own build, as the mining service does for
  stored graphs. Before, a Python dependency was read as a versioned dependency
  of nothing, so its re-exports and wildcard imports were not resolved:
  - `requests.get` did not lead to `requests.api.request`, which gave
    `unknown/unresolved_dispatch`.
  - `yaml.safe_load` passed no Loader to `yaml.load`, which gave `conditional`
    instead of `unreachable/conditions_not_met`.
- Linked reach v0.51.0:
  - Python classes bound by a wildcard import resolve as arguments.
  - A Go project checked out below a `testdata` directory keeps its `main`
    entry point, so code that only uncalled functions reach is
    `unknown/only_from_uncalled_code` again.

### Changed

- Linked reach v0.49.0. AWS Lambda handlers count as entry points for crypto and
  vulnerability reachability. This covers functions that a `serverless.yml` or
  AWS SAM template names, Java `RequestHandler`, Go `lambda.Start`, and
  Powertools for AWS Lambda.

### Added

- **`vulnerabilities reach <path>` says which known vulnerabilities your code can reach.** It
  resolves the pinned dependency closure, reads each dependency's source from this machine (npm
  `node_modules`, Go module cache or vendor, Python venv, Cargo registry or vendor, Maven `~/.m2`
  sources jars), and gives one verdict per dependency and advisory: `reachable`, `conditional`,
  `unknown`, `unreachable` or `not_analyzed`, with call chains. Output as a table, JSON or
  CycloneDX 1.6 VEX; `--fail-on` sets the exit status. Fail-closed: anything the analysis cannot
  prove is never `unreachable`. Rulesets from the API (`--ruleset`) come with the server side.
  Checked end to end on Go, Python and Java projects with real vulnerable dependencies
  (`pkg/vulnreach/testdata/e2e-real/run.sh`).

## [0.22.0] - 2026-12-04

### Added

- **`ai-usage` reports an `agent_tool` finding only when an agent tool runs it.** A shell, file or
  HTTP call matched by an `agent_tool` rule is kept when a LangChain, MCP, OpenAI Agents or CrewAI
  tool reaches it, with that tool as entry point; the same call elsewhere is not reported. (#189)

## [0.21.1] - 2026-12-03

### Fixed

- **A scan of many small files no longer fails with `413 WFP too large`.** The upload cut the WFP
  into 1 MiB blocks at any byte, and a 1 MiB block of small files held more files than
  api.scanoss.com accepts in one request (128). Blocks are now cut where a file record starts
  and hold at most `DefaultScanChunkFiles` (128) records; `WithChunkFiles` changes the limit.
- **A server with a lower file limit no longer fails a scan.** When the server refuses a block
  with `413` and names its limit (`max_files`, or `burst_capacity` for a token-bucket tenant),
  the SDK splits that block to the limit and uploads the pieces, once. Any other `413` still
  fails the scan with a `*StatusError`.

## [0.21.0] - 2026-12-03

### Added

- **`ai-usage` reports where source code uses AI:** the model and provider of each AI SDK call,
  model loads that can run code, and LLM output reaching a shell, `eval` or SQL, in Python,
  JavaScript and TypeScript. The raw output gains an `ai_usage` section (`schema_version` 2.2).
- **Each finding says whether it runs:** `reachable` from an `entry_point` (a framework route,
  a `main`, top-level code), `unreachable` or `unknown`. `--reachability=false` skips the walk.
- **`ai-usage` lists the MCP servers that MCP client configs launch,** judged `malicious`,
  `vulnerable`, `unpinned` (no version), `clean` or `unknown` by the SCANOSS vulnerabilities API.
  A lookup that fails with an API key ends the run with exit code 1.
- **`-f cyclonedx` writes an AIBOM, and `--fail-on` gates a build on it:** `--fail-on high` exits
  with code 2 when a finding has that risk or higher.
- **`scan --include ai` adds the same `ai_usage` section to a scan;** `--reachability` is off by
  default there.
- **`ai-usage` types the client objects of the SDKs its rules cover,** so a model call on a
  client is found whether the client is a local, a module-level object, a `self` field or built
  on the same line; two different findings of one rule on one line are both reported.
- **AI rules are downloaded with the API key and cached encrypted;** without a key, or without
  rules for the requested languages, the run exits with code 3. `--rules-dir` uses local rules.
- **`--max-stale-age`, `--strict` and `--no-cache` control the rules cache as in crypto-finder;**
  `--max-stale-age 0` never uses an expired copy. An interrupted run removes the unpacked rules.
- **`sbom` and `enrich` keep a raw document's `ai_usage`,** so a converted AIBOM matches the one
  `ai-usage` writes.
- **Go programs get the same report from `pkg/aiusage`:** `Scan(ctx, dir, Options)` loads the
  rules itself, and `Render` writes the raw document or the AIBOM.

## [0.20.0] - 2026-11-27

### Added

- **Token-aware snippet matching (WFP2), opt-in with `--enable-wfp2`.** The classic fingerprint
  keys on raw code, so renaming identifiers, adding a prefix or suffix to them, or injecting
  comments is enough to make a snippet stop matching. WFP2 strips comments and normalises
  identifiers before winnowing, so detection survives those edits. The flag is available on `scan`,
  `scan wfp` and `wfp`: `scan` generates a `wfp2=` block alongside the classic one and sends the
  `enable_wfp2` opt-in with the request, `scan wfp` forwards the `wfp2=` blocks already in a `.wfp`,
  and `wfp` only generates them. Off by default — without the flag the WFP and the scan request are
  byte-for-byte unchanged, and the API capability-gates the opt-in, so an older server simply
  ignores it (#144, roadmap #58).

## [0.19.0] - 2026-11-17

### Added

- **The Go standard library is a dependency of every `go.mod`.** Every Go binary links it, and
  most Go vulnerabilities are in it, but the SBOM listed only the required modules. A Go root now
  declares `pkg:golang/stdlib@<version>`: the `toolchain` directive when set, else the `go`
  directive (`go 1.26.11` gives `stdlib@go1.26.11`). It is named `stdlib`, as the Go
  vulnerability database, Syft and Grype name it (#140, part of #138).

### Fixed

- **Go components are named by their full module path.** A Go module was named by the last
  element of its path (`sdk` for `go.opentelemetry.io/otel/sdk`), and scanners such as Grype,
  which look Go vulnerabilities up by that name, matched nothing: a vulnerable Go project's SBOM
  came out clean. CycloneDX `name` and SPDX `PackageName` now hold the module path (#139, part
  of #138).

## [0.18.0] - 2026-11-17

### Added

- **Transitive Go module edges.** When a `go` is on PATH, `scan --include deps` and
  `dependencies --extract-local` resolve `go.mod` with `go list` and `go mod graph`, so the
  dependency graph carries the transitive edges `go.mod` alone leaves unknown. This reaches the
  module proxy with your environment and needs a `go` at least as new as the module's `go`
  directive; when `go` fails, `go.mod` is read on its own and a warning says why.
  `--toolchain none` turns it off (no network access); `--toolchain go` asks for it explicitly.

### Security

- **Built with Go 1.27.4.** Fixes GO-2026-6859, an HTTP/1 `net/http` vulnerability the CLI
  reached through its API client.

## [0.17.0] - 2026-11-06

### Added

- **`LocalPurl.Dev`** says the manifest declares a dependency only to develop the project:
  `devDependencies` in `package.json` and `package-lock.json`, Maven's `test` scope, Gradle test
  configurations, and the `pyproject.toml` groups and development extras. `dependencies` output
  gains `"dev": true` on those entries.

### Fixed

- **`pyproject.toml` is read as TOML.** The line-based reader dropped a one-line
  `dependencies = ["requests>=2.31"]`, invented dependencies from other strings such as
  `readme = "README.md"`, misread Poetry tables, and never read `[dependency-groups]`. It now
  reads `[project]` dependencies, each extra in `[project.optional-dependencies]`, each PEP 735
  group and Poetry's dependencies, dev-dependencies and groups, with the table as `Scope`, such as
  `project.optional-dependencies.dev`. A malformed file is now an error instead of a partial list.
- **Development extras are dev in `poetry.lock` and `uv.lock` graphs.** An extra named for
  development (`dev`, `test`, `lint`, `docs` and the like; see `pkg/dependencies/README.md`) marks
  its dependencies dev, as the manifest parser does. Other extras stay runtime.

## [0.16.0] - 2026-10-30

### Added

- **Snippet classification on `scan`**, opt-in. `--classify-snippets` scores each snippet match
  with a local classifier (github.com/scanoss/snippets-classifier) and proposes whether it is a
  false positive, recording the verdict, the probability and the model version. It downloads
  each matched OSS file from `/v3/file-contents/`, so it needs an API key with file-contents
  access and counts against the quota. It works with every format: `raw` adds
  `snippet_classification` to the evidence, CycloneDX appends it to the occurrence's
  `additionalContext`, and SPDX, which has no per-file data, does not carry it.
  `--classify-threshold` (default 0.7, strictly between 0 and 1) sets the probability at or above
  which a match is proposed. `--classify-filter` removes the proposed false positives, and any
  component and advisory left with nothing; it never removes file matches, dependencies,
  unscored matches or `bom.identify` claims. Both need `--classify-snippets`, and a bad value is
  rejected before anything is uploaded. A summary on stderr gives how many matches were scored,
  proposed, removed and left unscored, and says when the API refused file contents (401/403).
  At 0.7 the classifier proposes for a person to confirm: on 8 public application repositories
  (876 snippet matches) its false-positive precision was about 0.71 and recall 0.90, so
  filtering drops some real matches. Use a higher threshold such as 0.9 to filter, and do not use
  filtering in place of review. SDK: `scanpipeline.Options.FilterFalsePositives`,
  `Result.Classification` and `sbom.Inventory.RemoveFalsePositiveSnippets`.

## [0.15.0] - 2026-10-23

### Added

- **`--max-components`** on `scan` and `scan wfp`, and **`scanoss.WithMaxComponents`** with
  `scanoss.ComponentLimit`, choose how many components the server reports: a positive integer
  (leading zeros allowed) or `all`. `ComponentsUpTo`, `AllComponents` and `ParseComponentLimit`
  build a limit; an invalid value is rejected before anything is uploaded. The SDK sends it as
  the `max_components` query parameter on every block of the upload. For a full-file match the
  server reports the best N components of the project ranking plus up to three context picks
  (folder, file alone, origin), each labelled in the match's `context`; a snippet block gets up
  to N candidates; `all` is no limit. Unset sends nothing, so requests and results are
  unchanged. The scanoss.api server must support the parameter; a server that does not will
  ignore it.

## [0.14.2] - 2026-10-23

### Fixed

- **macOS release binaries are signed and notarized**, so a browser download no longer
  triggers the Gatekeeper "Apple could not verify" dialog.

## [0.14.1] - 2026-10-21

### Security

- **A redirect to another host no longer receives the API key.** Go drops only
  `Authorization`, `Cookie` and `WWW-Authenticate` when a redirect changes host, so a 3xx
  from the API sent `x-api-key`, `x-Session` and every `Config.Headers` entry to the host it
  named. The SDK now removes them whenever a redirect leaves the API's host and port,
  including through a caller's `Config.HTTPClient`, whose own `CheckRedirect` still applies.
  Same-host redirects keep them, as does an upgrade from `http` to `https`. A downgrade to
  `http`, or any later hop once a redirect has left the API, drops them.

## [0.14.0] - 2026-10-21

### Added

- **`Config.UserAgent`, `Config.Headers` and `Config.HTTPClient`** let a program identify
  itself to the SCANOSS API. Every request now sends `User-Agent: scanoss.go/<version>`
  instead of Go's default, with `UserAgent` in front of it when set. `Headers` are sent on
  every request; `New` rejects the headers the SDK sets itself, so they cannot replace the
  API key. `HTTPClient` sends the requests instead of the client the SDK builds, and its
  transport sees the context of each call, for tracing or request-scoped headers. `New`
  rejects it together with `Proxy`, `CACertFile`, `InsecureTLS` or `Timeout`, which it
  would ignore.

## [0.13.0] - 2026-10-21

### Added

- **`pkg/dependencies/resolve/toolchain`** builds the dependency graph by running the
  ecosystem's own tools on a manifest, for projects whose lockfile does not record the whole
  graph. It resolves `go.mod` with `go list -m all` and `go mod graph`: the members are the
  modules the build selects, the edges run between those selected versions, and `replace` is
  applied as for the `go.mod` lockfile. A `go.work` is ignored (`GOWORK=off`), so each module
  resolves on its own: the other workspace modules are not local nodes, but the versions
  `go.mod` requires, or local nodes only through a directory `replace`. A tool problem never
  fails the call; it is reported on the root with the new reasons **`tool_missing`**,
  **`tool_failed`** and **`timeout`** (`unknown`), or **`registry_unreachable`** (`partial`,
  with the modules the tool resolved without the registry). The tools run on files the scanned
  repository controls, so callers run them in an isolated sandbox. They need no credentials,
  take the registry or mirror from `Options.Env`, and each run has a timeout and capped output.
- **`pom.xml`** is resolved with `mvn` from `PATH` (never the repository's `mvnw`) and the
  verbose tree of `maven-dependency-plugin` 3.8.1, as one root per module of the reactor, each
  with the versions that module resolves and its own `pom.xml` as `Lockfile`. Edges
  to the nodes Maven omits for a duplicate, a conflict or a cycle are kept, sibling modules are
  local nodes, and `test` dependencies are dev. A module that fails is `unknown`
  (`tool_failed`), or `partial` (`registry_unreachable`) when Maven could not reach the
  repository, and so is a module Maven skipped because of it; the others keep their graph. A
  dependency whose POM is missing makes the roots that reach it `partial`
  (`unresolved_dependency`). Maven reads its mirrors from the caller's `settings.xml`, and the
  run writes a hidden tree file into each module's directory, which `Resolve` removes.

### Security

- **Binaries, the Docker image and libscanoss are now built with Go 1.27.3**, which fixes
  GO-2026-6809 in `crypto/x509`.

## [0.12.0] - 2026-10-19

### Added

- **`pkg/dependencies/resolve`**, a dependency graph with edges: nodes are `purl@version`, and
  each manifest is a root with its members, its edges and a status (`complete`, `partial` or
  `unknown`) with a reason. `Member.Direct` tells declared packages from those only in the
  lockfile. `Node.Local` marks the project's own packages, such as a workspace, path crate or
  `PATH` gem that another package depends on; they keep their edges, so consumers skip them to list third-party
  packages without losing what they pull in.
- **`Member.Dev` and `Root.DevKnown`** tell dev dependencies from runtime ones, per root: a
  member is dev when the root reaches it only through its dev dependencies, so it can be left
  out of an SBOM. `DevKnown` is false when the manifests do not say which direct dependencies
  are dev, and then no member is dev. `package-lock.json`, `yarn.lock` and `pnpm-lock.yaml`
  read `devDependencies`, `Cargo.lock` the member manifests' `[dev-dependencies]`,
  `Gemfile.lock` the `development` and `test` groups of the `Gemfile`, which it now reads,
  `poetry.lock` the dev groups of `pyproject.toml`, `uv.lock` each root's `dev-dependencies`
  groups, and `composer.lock` `require-dev`.
- **`pkg/dependencies/resolve/lockfile`** builds that graph from `package-lock.json` (v2 and v3,
  including nested `node_modules` versions and workspaces), `yarn.lock` (v1 with `package.json`,
  and berry with workspaces), `pnpm-lock.yaml` (5.x, 6.x and 9.x), `Cargo.lock` (with a root
  per workspace member when the member manifests are available), `Gemfile.lock`, `poetry.lock`
  (with `pyproject.toml`) and `composer.lock` (with `composer.json`). It runs no process, and
  caps the bytes, nodes and edges it accepts from a lockfile.
- **`npm-shrinkwrap.json`, `uv.lock` and NuGet `packages.lock.json`** are resolved too. `uv.lock`
  gives a root per workspace member at its `pyproject.toml`. `packages.lock.json` merges every
  target framework into one root named after the project file beside it, with the solution's
  other projects as local nodes; it does not record dev dependencies.
- **`gradle.lockfile`, `Pipfile.lock` and `go.mod`** are resolved as module lists. They pin
  every package but record no edges, so their roots are `partial` with the new reason
  **`edges_unknown`**. `Pipfile.lock` reads the `Pipfile` for direct and dev dependencies, and
  `go.mod` marks requirements without `// indirect` as direct and applies `replace`.
- **`dependencies --extract-local --graph`** prints the dependency graph resolved from every
  lockfile under the path, merged into one JSON document, so the resolver can be tried on a
  real project.
- **`dependencies --extract-local --format raw|cyclonedx|spdx`** renders a project's dependencies
  as the same inventory `scan --include deps` writes, with no API call. Without `--format` the
  command prints the flat per-file list it always did.
- **The dependency graph in every output format.** `raw` (`schema_version` `2.1`) adds a
  `dependencies` list with one root per resolved manifest (lockfile, ecosystem, status, reason,
  `dev_known`, `direct`, edges), marks the components a root pulls in transitively with the `transitive`
  match type, and marks the project's own packages with `local`. CycloneDX adds an
  `application` component per root, a `dependencies`
  entry for every component and a `compositions` entry per root (`complete`, `incomplete` or
  `unknown`), and a `scanoss:local` property. SPDX adds a project package the document
  `DESCRIBES`, a package per root and `DEPENDS_ON` relationships, and a `scanoss:local` comment.
- **`pkg/sbom/depsource`** builds an `sbom.Inventory` from a project's dependency files: the
  lockfile graph with dev members pruned, plus the manifests no lockfile covers parsed flat. It
  is what `scan --include deps` and `dependencies --format` share.

### Changed

- **`scan --include deps` lists the lockfile-resolved versions in place of the manifests' range
  entries.** Where `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`,
  `Gemfile.lock`, `poetry.lock` or `composer.lock` covers a manifest, the output lists every
  runtime package the lockfile resolved, direct and transitive, with its edges, instead of
  entries such as `pkg:npm/left@^1.0.0`. Dev dependencies are left out of every format. A
  lockfile that cannot be read gives an `unknown` root with no packages. Manifests no lockfile
  covers (`pom.xml`, `go.mod`, `requirements.txt`, …) keep their flat declared entries.
- **`github.com/pelletier/go-toml/v2` updated to v2.4.3**; v2.2.4 panics on some malformed TOML.
- **CycloneDX `metadata.component` always carries a `bom-ref`** (the project name), so the
  dependency graph has something to hang from and a consumer can address the project.
- **`sbom` and `enrich` skip the project and root placeholders** when reading a CycloneDX or
  SPDX document, so an `application` component without a purl no longer becomes a component
  named after a manifest. The graph itself round-trips through `raw` only.

## [0.11.0] - 2026-10-14

### Changed

- **Direct dependencies updated to their latest releases**, including `scanoss.api-sdk` v0.31.0 and
  `cyclonedx-go` v0.12.0.

### Security

- **Binaries, the Docker image and libscanoss are now built with Go 1.27.2.** The module now
  requires Go 1.26 or later.

## [0.10.0] - 2026-10-07

### Added

- **`match_index`** on each matched file in `raw` output: the component's place among the file's
  candidates, `0` being the file's origin. Rebuilding a file's candidates from `raw` no longer puts
  a fork or mirror first.

### Changed

- **Components are ordered by the files they explain**, primary matches first, in every output
  format. A self-scan now lists the project first and its forks and mirrors last.
- **`bom.replace` re-points a file at its own candidate** with the replacement PURL, rather than
  any catalog entry with that PURL, which could be a different release.

## [0.9.0] - 2026-09-28

### Added

- **`confidence` on each matched file's evidence** (`LOW`, `MEDIUM` or `HIGH`), the reliability
  grade the scanner gives each match. It was previously dropped from the output.

## [0.8.3] - 2026-09-26

### Changed

- **Model weight files are skipped by default** when scanning and fingerprinting (`.safetensors`,
  `.gguf`, `.onnx`, `.pt`, `.bin` and similar). Any `.bin` file is now skipped; pass
  `--all-extensions` to include them.

## [0.8.2] - 2026-09-23

### Changed

- **Breaking: the library skips licence headers by default**, matching the CLI, so the WFPs library
  callers produce change. Pass `wfp.WithoutSkipHeaders()` to keep the old fingerprints; the CLI is
  unaffected.

## [0.8.1] - 2026-09-17

### Added

- **`--identify` / `--ignore`** on `scan` and `results`, and `bom.identify` / `bom.ignore` in
  `scanoss.json`: `ignore` drops the named components, `identify` marks them `"identified": true`
  and moves them first. Both match a component's canonical PURL, not its aliases.
- **`--skip-headers` / `--skip-headers-limit`** on `scan` and `wfp`, on by default: licence headers,
  comments and imports are left out of the fingerprint. This changes every WFP;
  `--skip-headers=false` restores the old ones.
- **`--ranking-threshold`** on `scan` and `results` drops matches from components ranked worse than
  the threshold. Unranked components are never dropped.
- **`scanoss.WithBOMReport`, `scanoss.WithRankingThreshold` and `scanoss.WithFingerprintOptions`**
  expose the same features to library callers.

### Fixed

- **`results <id>` applies the BOM rules** through a new `--settings` flag, so resuming a scan gives
  the same output as a full scan.
- **`bom.remove` protection honors `bom.identify`** as well as `bom.include`.

### Notes

- `bom.identify` protects its components from `bom.ignore`, `bom.remove` and the ranking threshold.
- `settings.file_snippet` in `scanoss.json` overrides the `--skip-headers` and `--ranking-threshold`
  flags, as in `scanoss.py`.

## [0.8.0] - 2026-08-10

### Added

- **`components releases`** — list a component's releases (version, date, notes, url) for a
  PURL; `--requirement` narrows to a version or semver range, `--limit`/`--offset` paginate.
- **`scanoss.SetLogger`** routes every SDK package's diagnostics through one logger;
  `pkg/filter` reports the rules applied and each exclusion at Debug.
- **`sbom.Inventory.Add`** keeps one entry per component, merging evidence; a detected
  component wins over a declared one (scope and metadata).
- **`wfp.Stream`** fingerprints into an `io.Writer`, writing each file's block as it
  completes instead of holding the whole WFP in memory. Block order is completion
  order — scan results are unaffected; use `Files` for byte-reproducible output.
  `wfp.StreamFolder` is `Folder`'s collection with `Stream`'s memory profile.
- **`Scan.WFPReader`** scans a WFP read from an `io.ReaderAt` — `Scan.WFP` without the
  in-memory requirement, for a caller whose WFP lives in a file.

### Fixed

- **The SDK is silent until `SetLogger` is called** — no uninvited writes to stderr.
- **`Options.SkipDirs` and friends** now add to the built-in lists instead of replacing
  them, and still apply when the built-in flags are off.
- **`scan --include deps`** no longer applies the scanning folder rules to the manifest stage.
- **`DecorationPipeline.Run`** skips a non-decoration service with a warning instead of
  discarding the run.
- **A scan that fingerprinted nothing fails**, naming the cause.
- **An unset `Scope` counts as detected** on a merge, as the field documents.
- **Fingerprint failures are reported** (directories handed to `wfp.Files` included) and
  advance the progress callback, so `done` reaches `total`.
- **`wfp.Files`/`Folder` output and `Result.Files` are sorted by path** — multi-threaded
  runs of the `wfp` command are byte-reproducible. (The scan path streams instead and
  keeps completion order — see Changed.)
- **Inverted size bounds (`min` > `max`) are warned about and ignored** instead of silently
  excluding every matching file.

### Changed

- **An enrichment failure no longer fails the command** — it warns and still emits the base
  inventory, exiting 0.
- **The combined WFP stream is built once, as bytes** — the string-to-bytes conversion that
  duplicated the whole WFP in memory at its peak is gone.
- **The scan upload reads the WFP from any positional source** (`io.ReaderAt`) instead of
  requiring it in memory. Chunk requests keep their explicit length and can be replayed
  on a retry. No public API change.
- **`Scan.Folder` and `Scan.Files` spill the WFP to a temporary file and upload from
  it** — the stream never sits in memory whole, so peak memory no longer grows with the
  tree scanned. The uploaded WFP's block order is completion order and varies between
  runs; scan results are unaffected. `Scan.WFP` still takes the bytes it is handed.
- **BREAKING — the filter profiles read the project's settings themselves:**
  `filter.Scanning(s)`, `Fingerprinting(s)`, `Dependencies(s)`; `DefaultOptions` is gone.
- **BREAKING — `filter.Options` renames:** `FolderDefaults`/`FileDefaults` →
  `BuiltinFolderRules`/`BuiltinFileRules`, `PreserveDependencyManifests` → `KeepManifests`,
  `SkipExtensions` → `SkipExts`; new `SkipDirExts`, `SkipPatterns`, `SizeRules`.
- **BREAKING — `pkg/scanner` and `pkg/fingerprint/wfp` merge into `pkg/wfp`:** `Folder`
  collects and fingerprints; `Files` fingerprints a list as-is.
- **BREAKING — `scanpipeline`:** `Build`/`Enrich` give way to `Enricher` (returns an error);
  `Options.Filter`/`DependencySettings` → `ScanFilters`/`DependencyFilters`;
  `Result.ProcessErrors` is `[]error`; new `EnrichError`.
- **BREAKING — `scanpipeline` streams the WFP through a temporary file:** peak memory no
  longer grows with the tree scanned. `Result.WFP` is gone — pass `Options.WFPWriter` to
  keep the stream as it is generated (a file to save it, a `bytes.Buffer` for the old
  behavior). Block order is completion order and varies between runs.
- **BREAKING — `DependencyParser.ParseFiles` returns the per-file errors**
  (`map[string]error`) instead of printing them.
- **BREAKING — the `Service` values `DecorationPipeline` rejects are unexported.**
- **BREAKING — `pkg/output` is now `internal/output`.**

### Removed

- **BREAKING —** `scanner.GenerateWFP`, `wfp.GenerateFingerprint`, `wfp.CombineFingerprints`
  and `WorkerPool` (use `wfp.Folder`/`Files`); `scanner.CollectFiles`(`WithOptions`) (use
  `filter.Collect` with a profile); the exported filter matcher machinery; `settings.Resolve`
  and the per-operation `*Filter` helpers (compose `Detect(dir)` then `Load(path)`); the
  manifest-format types and string helpers in `dependencies/parsers` (use `ParseFile`);
  `settings.GetSBOMData`/`SBOMData`/`FormatSBOMParam` (v3 applies BOM rules through
  `pkg/postprocess`); `Config.Logger` (use `scanoss.SetLogger`).
- `parsers.RemoveDuplicates`, `output.Writer.WriteFormat`, `DefaultPostSize`, `GRAM_WFP1`,
  `WINDOW_WFP1`.

## [0.7.0] - 2026-08-03
### Fixed

- **A transient network error no longer discards a whole scan.** Network errors, truncated
  responses and 429/5xx are retried with exponential backoff; a `Retry-After` still wins.
- **A chunk the server already holds no longer fails the scan.** `409 RANGE_CONFLICT` means the
  upload completed, so it counts as success.
- **A partial enrichment no longer passes for a complete one.** The components a failed request
  left without data are named on stderr.

### Added

- **`Config.RetryBackoffBase`** — the first backoff wait, doubled per attempt (default 250ms).

### Changed

- **`Config.MaxRetries` covers every transient failure**, not only a 429/503 with `Retry-After`.
  A negative value disables retries, as `Timeout` does.
- **BREAKING — `Config.MaxRetryAfter` is now `Config.MaxServerRetryWait`.**
- **BREAKING — the decoration pipeline result is typed per layer.** `PipelineResult.Services`
  gives way to `Licenses`, `Cryptography`, `Geoprovenance` and `Vulnerabilities`, each a
  `*Layer[T]`; an unreadable response lands in `Errors`.
- **BREAKING — `ChunkError.Index` is now `ChunkError.Purls`**, naming the components left
  without data.
- **BREAKING — the `scansource` adapters lose their `From` suffix**: `FromScanResult` →
  `Inventory`, `LicensesFrom` → `Licenses` and likewise the rest; `LicenseKey` → `Key`.

### Removed

- **`scanoss.As` and `scanoss.Result`** (with `Responses`, `Merged`, `Unmarshal` and `String`) —
  no exported function returned a `*Result`, so none of them could be reached from outside.

## [0.6.0] - 2026-07-31

### Fixed

- **A component's `rank`, `release_date` and `artifact_name` reach the inventory.** All three
  were dropped, so two components matching the same file looked equally strong.
- **A request is bounded by a 120s timeout** (`Config.Timeout`; negative disables it).
  Waiting for a server that accepted the request and went quiet had no bound before.
- **Any 2xx counts as success.** A `201` or `204` used to surface as an error.

### Removed

- **The `attributions` command** — `POST /sbom/attribution` is not in the v3 contract.
  Use `licenses attribution`.
- **`pkg/api` and `pkg/batch`** — a second transport stack with no context, retries or
  timeout, used only by the C bindings, which now go through `pkg/scanoss`.
- **`scanoss.NewHTTPClient` and `scanoss.HTTPClientOptions`** are now private.

### Changed

- **`scanoss.New(Config) (*Client, error)`** replaces `scanoss.Option` and the `With*`
  client options; `Proxy`, `CACertFile`, `InsecureTLS` and `Timeout` are now fields.
- **`WithScanIDNotify` is a `ScanOption`**, passed to the scan call, not to the client.

## [0.5.0] - 2026-07-30

### Added

- **`bom.replace` is applied.** A scan result whose match is covered by a replace rule is now
  re-pointed at the rule's `replace_with` component; previously the rule's PURL was sent to the API
  but the result was never rewritten, so the section did half its job in silence. Rules are scoped
  by `purl`, `path` or both, and where several cover one file the most specific wins. Applied after
  `bom.remove`, and only to matches that survived it. The `license` field of a replace rule is not
  supported yet.

### Fixed

- **The scan progress bar no longer runs backwards.** The server scans in passes that each restart
  their own counter, and the bar was fed those numbers directly: it reached 100%, dropped back, and
  finished a successful scan drawn near empty.
- **A scan whose session expired no longer hangs.** `expired` is terminal, but was treated as "still
  running", so the CLI polled a dead session until interrupted.
- **A command invoked without its required argument now fails.** It printed its help to stdout and
  exited `0`, so `scanoss-cli scan $DIR` with an unset variable reported success having scanned
  nothing and fed usage text to whatever consumed the results. Help now goes to stderr and the exit
  code is non-zero. A namespace command with no subcommand (`scanoss-cli config`) still succeeds:
  it was not asked to do anything.
- **`scanpipeline.Run` rejects a nil `Options.Client` instead of panicking.** The client was only
  reached inside the scan goroutine, so the panic could not be recovered by the caller and `Run`
  returned a nil error as the process was torn down.
- **Upload progress is reported once per block, in order.** Every upload worker reported
  concurrently, so `ScanReporter.Uploading` received duplicated and out-of-order counts: an upload
  bar ran backwards and settled below 100% because the last report was not the highest. Calls are
  now serialised, which also means a reporter needs no lock of its own.
- Enrichment layers appear when they start rather than when their first response arrives.

### Changed

- **BREAKING — progress is reported per stage.** `Progress`, `ProgressFunc`, `WithProgress`,
  `PipelineProgress`, `DecorationPipeline.OnProgress` and `.Snapshot` are removed. Use
  `ScanReporter` and `DecorationReporter`, registered per call with `WithScanReporter` and
  `WithDecorationReporter`; every decoration method takes `opts ...DecorateOption`.
- **BREAKING — `pkg/scanpipeline` reports every layer through `Options.OnProgress`**, replacing
  `OnCollect`, `OnFingerprint`, `OnDependencies` and the SDK's separate callback.
- **BREAKING — `pkg/scanpipeline` no longer parses `--include`.** `Layer`, `Set` and `ParseLayers`
  moved to the CLI; `Options` takes `Services` and `SourceDeclared`; `Build` and `Enrich` changed
  signature.
- **BREAKING — `--default-filters` is replaced by `--all-extensions` and `--all-folders`** on `scan`
  and `wfp`. In the library, `filter.Options.Defaults` splits into `FileDefaults` and
  `FolderDefaults`.
- The scan status is polled every 2 seconds rather than 5.

## [0.4.0] - 2026-07-29

### Added
- **`config`** — store `api-url`, `api-key`, `proxy` and `ca-cert` in
  `~/.scanoss/settings.json` instead of repeating flags: `config set`, `get`, `list`, `unset`,
  `path`. The API key is never displayed. Every setting resolves as
  **flag > `SCANOSS_<KEY>` > config file > default**.
- **`--proxy` and `--ca-cert`** on every command that reaches the API. `--proxy` overrides
  `HTTP_PROXY`/`HTTPS_PROXY` for one run and honours `NO_PROXY`; `--ca-cert` adds a PEM file's
  certificates to the system pool, verification still on. PAC is not supported.
- **`scanoss.NewHTTPClient`** builds an `*http.Client` with the same proxy and CA settings.
- **`--min-size` / `--max-size`** on `scan` and `wfp`, and **`--all-hidden`** to include dotfiles
  (version-control metadata stays excluded).
- **`--default-filters`, `--gitignore` and `--settings` on `wfp`**, so it collects files exactly
  the way `scan` does. **`--settings` on `dependencies`** likewise.
- **SDK:** `filter.FingerprintOptions`, `filter.DependencyOptions`, `filter.HiddenSource`,
  `settings.FingerprintFilter()`, `settings.DependencyFilter()`.

### Changed
- Files under 100 bytes are no longer skipped.
- **`pkg/filter` is the single source of filtering rules**, applied once during collection. The
  fingerprint layer no longer filters, so `GenerateWFP` and `GenerateFingerprint` fingerprint
  whatever they are given — a caller passing a list that did not come from collection now gets
  every file. **This is the only change here that fails silently rather than at compile time.**
- **SDK, breaking** — removed: `wfp.ShouldSkipFile`, `filter.NewMatcher`,
  `filter.DefaultSkippedDirs`, `filter.IngestOptions`, and `filter.Defaults`'
  `MinSize`/`MaxSize`. Use `filter.Build(filter.DefaultSource(filter.StdDefaults()))` plus
  `manifests.Is` to compose rules; `filter.CommonSkippedDirs` /`ScanOnlySkippedDirs`
  /`DependencyOnlySkippedDirs`; `filter.DependencyOptions`; and `filter.Options.MinSize`/`MaxSize`.
  Callers starting from `DefaultOptions`/`ScanOptions` need no change.

### Fixed
- **Version-control metadata is never collected.** `.git` could be fingerprinted and uploaded when
  the built-in filters and the hidden rule were both off — including `.git/config`, which can carry
  credentials.
- **License identifiers are validated against the SPDX list.** A non-canonical id is normalised;
  an unrecognised one, or a malformed expression, becomes a declared `LicenseRef` instead of
  producing an SBOM that fails validation.
- **SBOM packages carry the component name**, not the full PURL. CycloneDX gained a
  `serialNumber`, and the tool version moved to its own field.
- **`results` returns the same inventory as `scan`**, so a resumed scan can be rendered and
  converted. It accepts `--format` and `--include`.
- **`--default-filters=false` really disables them** — extension-skipped files were dropped anyway
  by a second, uncounted filter in the fingerprint layer.
- **`dependencies` honours `scanoss.json`** and reports what it filtered; `scan --include deps`
  and `dependencies` no longer disagree over `examples/`. A `skip` rule now also overrules the
  manifest exemption, so excluding a manifest by name works.
- `--min-size`/`--max-size` were ignored together with `--default-filters=false`.
- Zero-byte files and symbolic links are no longer fingerprinted, and the raw format emits
  `"components": []` rather than `null` when nothing matched.

## [0.3.0] - 2026-07-28

### Changed
- **BREAKING** — the raw inventory format now reports matched line ranges as structured objects
  (`{"start_line": 82, "end_line": 209}`) instead of `"82-209"` strings, matching the shape the scan
  engine already returns. `schema_version` is `2.0`; a `1.0` document carrying string ranges no
  longer parses. CycloneDX and SPDX output is unchanged.

## [0.2.0] - 2026-07-27

### Changed

- Renamed the CLI binary from `scanoss` to `scanoss-cli`. The `go install` path is now
  `go install github.com/scanoss/scanoss.go/cmd/scanoss-cli@latest`.

## [0.1.0] - 2026-07-16

Initial release of the SCANOSS Go CLI and SDK (`scanoss`).

### Added

- **`scan <path>`** — fingerprint a file or folder (WFP winnowing), upload to the SCANOSS v3 batch
  API in parallel chunks, and poll to completion; an interrupted scan resumes with
  `scanoss results <scan-id>`. `--format raw|spdx|cyclonedx` selects the output and
  `--include deps,vulns,licenses,crypto,geo` opts into extra layers, narrowed to what the chosen
  format can render (a layer it can't represent is skipped with an up-front notice).
  `scan wfp <file>` scans a pre-generated WFP.
- **`wfp <path>`** — generate WFP fingerprints only, without uploading.
- **`results <scan-id>`** — resume or poll a previous scan by its id.
- **`sbom <input>`** — offline: produce an SBOM from a scanoss raw inventory, or convert between
  CycloneDX 1.7 and SPDX 2.3 (input format detected from content). No API calls; best-effort (data
  a target can't represent — e.g. SPDX vulnerabilities — is dropped with a warning).
- **`enrich <input>`** — online: decorate an existing raw inventory, CycloneDX, or SPDX with the
  purl-keyed layers `vulns`/`licenses`/`crypto`/`geo`, with no source tree or re-scan (re-runnable
  to refresh). The output format defaults to the input's; `--format` converts in the same pass.
- **`dependencies [path]`** — parse local manifests, or query direct/transitive dependencies for a
  PURL.
- **`attributions [sbom]`** — attribution text from an SBOM file or a PURL.
- **Decoration commands** over the SCANOSS Services API v3: `vulnerabilities`, `licenses`,
  `cryptography`, `geoprovenance`, `copyright`, and `components`.
- **`raw` output** (default) — a neutral inventory in a versioned envelope (`schema_version` +
  `metadata` + `components` + `vulnerabilities`): detected and declared components in one
  `components` list tagged by `scope`, per-component layers (`licenses`, `cryptography`,
  `geoprovenance`) inline, and vulnerabilities as a flat top-level list. Each component records
  where it came from in `evidence` — scanned files that matched (`match_type` `file`/`snippet`) or
  the manifest that declared it (`match_type` `declared`). A bare scan (no `--include`) makes no
  decoration calls.
- **SBOM export** — SPDX 2.3 and CycloneDX 1.7, with the SCANOSS `url_hash` preserved (an SPDX
  `OTHER` external reference / a CycloneDX `scanoss:url_hash` property) and vulnerability detail
  (CVSS score/vector/method, CWE, EPSS).
- **Declared dependencies** (`--include deps`) are sourced directly from the project's manifests
  (`package.json`, `go.mod`, …) and decorated alongside the scan matches — no dependency-resolution
  round trip.
- **File filtering** — built-in defaults, `.gitignore`, and `scanoss.json` rules; client-side
  `bom.remove`.
- **Progress & status output** — live progress bars for every phase (fingerprint, upload, server,
  dependency parsing, each enrichment layer); status notices with icons and color (`⚠` warnings,
  `ℹ` info, `✓` success) on an interactive terminal (Windows 10+ included), disabled when
  piped/redirected or `NO_COLOR` is set; a `Results written to <path>` line for `--output`.
- **`-v, --verbose`** — structured `log/slog` debug output on stderr (the scan flow, each API
  request with method/URL/status/duration, fingerprinting, and decoration).
- **Go SDK** (`pkg/scanoss`) — scan and decoration services with a parallel decoration pipeline;
  `pkg/scanpipeline` assembles a neutral `sbom.Inventory`, and `pkg/sbom` reads and writes
  CycloneDX and SPDX (with `WithTool`/`WithAuthor`/`WithTimestamp` document-metadata options).
- **C shared library** (`libscanoss`) with Node.js and Python bindings.

[Unreleased]: https://github.com/scanoss/scanoss.go/compare/v0.40.0...HEAD
[0.40.0]: https://github.com/scanoss/scanoss.go/compare/v0.39.1...v0.40.0
[0.39.1]: https://github.com/scanoss/scanoss.go/compare/v0.39.0...v0.39.1
[0.39.0]: https://github.com/scanoss/scanoss.go/compare/v0.38.0...v0.39.0
[0.38.0]: https://github.com/scanoss/scanoss.go/compare/v0.37.0...v0.38.0
[0.37.0]: https://github.com/scanoss/scanoss.go/compare/v0.36.0...v0.37.0
[0.36.0]: https://github.com/scanoss/scanoss.go/compare/v0.35.0...v0.36.0
[0.35.0]: https://github.com/scanoss/scanoss.go/compare/v0.34.0...v0.35.0
[0.34.0]: https://github.com/scanoss/scanoss.go/compare/v0.33.0...v0.34.0
[0.33.0]: https://github.com/scanoss/scanoss.go/compare/v0.32.2...v0.33.0
[0.32.2]: https://github.com/scanoss/scanoss.go/compare/v0.32.1...v0.32.2
[0.32.1]: https://github.com/scanoss/scanoss.go/compare/v0.32.0...v0.32.1
[0.32.0]: https://github.com/scanoss/scanoss.go/compare/v0.31.4...v0.32.0
[0.31.4]: https://github.com/scanoss/scanoss.go/compare/v0.31.3...v0.31.4
[0.31.3]: https://github.com/scanoss/scanoss.go/compare/v0.31.2...v0.31.3
[0.31.2]: https://github.com/scanoss/scanoss.go/compare/v0.31.1...v0.31.2
[0.31.1]: https://github.com/scanoss/scanoss.go/compare/v0.31.0...v0.31.1
[0.31.0]: https://github.com/scanoss/scanoss.go/compare/v0.30.0...v0.31.0
[0.30.0]: https://github.com/scanoss/scanoss.go/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/scanoss/scanoss.go/compare/v0.28.0...v0.29.0
[0.28.0]: https://github.com/scanoss/scanoss.go/compare/v0.27.5...v0.28.0
[0.27.5]: https://github.com/scanoss/scanoss.go/compare/v0.27.4...v0.27.5
[0.27.4]: https://github.com/scanoss/scanoss.go/compare/v0.27.3...v0.27.4
[0.27.3]: https://github.com/scanoss/scanoss.go/compare/v0.27.2...v0.27.3
[0.27.2]: https://github.com/scanoss/scanoss.go/compare/v0.27.1...v0.27.2
[0.27.1]: https://github.com/scanoss/scanoss.go/compare/v0.27.0...v0.27.1
[0.27.0]: https://github.com/scanoss/scanoss.go/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/scanoss/scanoss.go/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/scanoss/scanoss.go/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/scanoss/scanoss.go/compare/v0.23.5...v0.24.0
[0.23.5]: https://github.com/scanoss/scanoss.go/compare/v0.23.4...v0.23.5
[0.23.4]: https://github.com/scanoss/scanoss.go/compare/v0.23.3...v0.23.4
[0.23.3]: https://github.com/scanoss/scanoss.go/compare/v0.23.2...v0.23.3
[0.23.2]: https://github.com/scanoss/scanoss.go/compare/v0.23.1...v0.23.2
[0.23.1]: https://github.com/scanoss/scanoss.go/compare/v0.23.0...v0.23.1
[0.23.0]: https://github.com/scanoss/scanoss.go/compare/v0.22.0...v0.23.0
[0.22.0]: https://github.com/scanoss/scanoss.go/compare/v0.21.1...v0.22.0
[0.21.1]: https://github.com/scanoss/scanoss.go/compare/v0.21.0...v0.21.1
[0.21.0]: https://github.com/scanoss/scanoss.go/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/scanoss/scanoss.go/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/scanoss/scanoss.go/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/scanoss/scanoss.go/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/scanoss/scanoss.go/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/scanoss/scanoss.go/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/scanoss/scanoss.go/compare/v0.14.2...v0.15.0
[0.14.2]: https://github.com/scanoss/scanoss.go/compare/v0.14.1...v0.14.2
[0.14.1]: https://github.com/scanoss/scanoss.go/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/scanoss/scanoss.go/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/scanoss/scanoss.go/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/scanoss/scanoss.go/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/scanoss/scanoss.go/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/scanoss/scanoss.go/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/scanoss/scanoss.go/compare/v0.8.3...v0.9.0
[0.8.3]: https://github.com/scanoss/scanoss.go/compare/v0.8.2...v0.8.3
[0.8.2]: https://github.com/scanoss/scanoss.go/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/scanoss/scanoss.go/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/scanoss/scanoss.go/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/scanoss/scanoss.go/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/scanoss/scanoss.go/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/scanoss/scanoss.go/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/scanoss/scanoss.go/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/scanoss/scanoss.go/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/scanoss/scanoss.go/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/scanoss/scanoss.go/releases/tag/v0.1.0
