# End-to-end run on real dependencies

## Eight ecosystems in one command

From this directory in a Git checkout, on Linux:

```bash
./run-matrix.sh > results.tsv 2> run.log
# Or use existing inputs without downloading:
./run-matrix.sh --offline /path/to/sources /path/to/venv > results.tsv 2> run.log
```

The default run needs Bash, Go (see the CLI module), Python 3.9+, curl, sha256sum, Maven
with a JDK, npm and Cargo with lockfile v4 support. It prepares the legacy projects in a
temporary copy, using Go, Maven and Cargo caches and `npm ci --ignore-scripts`. It reads
pinned Ruby, C#, C and Python sources without installing them or running app code.
The Python inputs come from a PyYAML source archive and a Requests wheel, not a build
of the old PyYAML extension. The matrix verifies source digests in both modes. Normal
package-manager caches can grow; an existing checkout's node_modules is not replaced.

`--offline SOURCE_ROOT PYTHON_PACKAGES` needs the inputs described in the Ruby/C# and
Rust/C sections, plus installed node_modules in **both** npm fixtures and populated Go
(including the CLI), Cargo and Maven (including source jars) caches. PYTHON_PACKAGES
can be a Linux virtual environment or site-packages with PyYAML 5.3.1 and Requests 2.30.0.
Only their verified Python source files go into a temporary static inventory. Paths are
relative to the invoking directory. To include CMS replay, set `CMS_WORKER` to a trusted
local worker executable (see below). The command never connects to UAT or Earnie.

Only a zero exit status confirms the full run. Stdout has 33 tab-separated rows without
a header (18 legacy, 11 Ruby/C#, 4 Rust/C), or 39 with the optional six CMS cases:
project, versioned purl, advisory, verdict, reason (`-` when absent). `fixed` records an
explicit version exclusion. Stderr includes Git revision, binary hashes and reach version.
These are regression expectations, **not an accuracy score**: PyYAML safe_load is a known
over-report and REXML text alone is `unknown`, not `unreachable`. Review drift rather than
automatically replacing expected results. Run `python3 -B -m unittest test_matrix.py` for
quick input and result guard tests.

## Measure CLI stages

Set `SCANOSS_REACH_TIMINGS=1` to collect elapsed milliseconds. The source matrix
writes one tab-separated line per successful CLI invocation to stderr. The fields
are `reach_timing`, project, fetch, parse, resolve, analyze, render and total.
Only accept timings after a successful matrix run. The scheduled job retains
these values in `timings.tsv` separately from the pinned verdicts. Compare
multiple runs on similar machines. The matrix uses small local card sets,
so it does not measure lease downloads or loading the full release.

On a standalone `vulnerabilities reach` command the same opt-in writes one
`SCANOSS_REACH_TIMINGS ` JSON line to stderr, including on command errors.
Check the exit code before using it. Fetch includes lease, cache and extraction
work. Parse includes reading and indexing rules. Analyze includes API calls
when online. Total also covers setup, writing output and cleanup. Milliseconds
are truncated, so zero may mean either an unattempted stage or sub-ms work.
No source paths, arguments or credentials appear in the timing record.
The ordinary stderr diagnostics remain separate and may name local files.

## Check saved online reports without contacting the server

For fresh server evidence, follow the [UAT collection procedure](UAT.md).

Use the sorted 33-row `results.tsv` from the source workflow artifact (not a CMS run).
If using successful local source-only output, sort it with `LC_ALL=C sort` first.
For each non-C project, save the JSON from an independently authorized
`vulnerabilities reach` run with `--offline=false --no-offline-fallback --no-cache --format json`
as `online-nofallback-<project>.json` in a fresh directory. Use the same dependency inputs.
Keep raw reports outside Git. Supply the expected rules version independently:

```bash
python3 -B check_online.py results.tsv "$REPORT_DIR" "$EXPECTED_RULES_VERSION"
```

The check requires 31 matches across 24 projects. The two vendored C cases run locally
even without fallback and do not count as server evidence. Each report must show a
positive server count, no local dependencies and none without server data. These counts
are per report, so any incomplete coverage conservatively fails the whole project.
Unrelated advisories are allowed; each expected target must occur exactly once with the
expected verdict and reason. For example, the server also reports GHSA-228g-948r-83gx for
Loofah 2.18.0, which is not in the baseline. A fixed version needs an explicit
`not_affected_version` row. Each verdict must carry the expected direct or transitive flag,
and a positive one needs a chain whose components run from the application through the
expected intermediaries to the target, in order: Express or body-parser for qs,
rails-html-sanitizer for Loofah, FluentAssertions.Json for Newtonsoft.Json, and reqwest then
hyper for h2. The functions inside each component are not compared.
A changed ruleset or missing graph can cause drift; investigate it rather than changing
the baseline automatically.

This checks saved reports, not the identity or freshness of the server, the command
used to collect them, or parity with another client. Record those separately.
Keep the reviewed digest in `check_online.py` in sync with the source workflow.

For Go, record whether the pinned module sources were available to the client.
The server graph alone does not type every call. From the repository root, run
`go test -count=1 ./pkg/vulnreach -run '^TestAnalyzeOnlineGoSourceEvidence$'`
to replay both JWT v5 examples with synthetic declarations and a fixed graph on
a local test server. An exact module cache or vendor match yields `reachable`;
an empty cache with no matching vendor version yields `unknown/unresolved_dispatch`,
not evidence that the call is absent. This control does not replace the real
dependency matrix or count as a successful online benchmark.

## Original four-ecosystem suite

Small projects with real, vulnerable dependencies, each in two forms: one that calls the vulnerable
code (`*-reach`) and one that uses the same dependency without calling it (`*-unreach`). `cards/`
holds the cards the generator wrote for those advisories on 2026-12-06 (vuln_rules), validated
against the stored graphs. `run.sh` downloads the dependencies (Go modules, PyPI wheels, Maven sources
jars, npm packages), runs `scanoss-cli vulnerabilities reach` on every project and compares the verdicts with
`expected.txt`. It needs `go`, `python3`, `mvn` and `npm`, and is not part of `go test`.

| Project | Dependency, advisory | Expected | Why |
|---|---|---|---|
| go-reach | jwt v3.2.2, GO-2025-3553 | reachable | `jwt.Parse` reaches `ParseWithClaims` |
| go-reach | yaml.v3, GO-2022-0603 | reachable | calls `yaml.Unmarshal` |
| go-unreach | same two | unreachable | only signs tokens and writes YAML |
| go-dead | same two | jwt unknown (`only_from_uncalled_code`), yaml unreachable | parses tokens only in `deadVerify`, which `main` never calls |
| go-jwt5 | jwt/v5 v5.2.1, GO-2025-3553 | reachable | the `#v5` rule of the card (every affected package gets a rule) |
| go-jwt5-chained | same | reachable | `jwt.NewParser().ParseUnverified(...)`: a method on a call result (reach#77) |
| py-reach | pyyaml 5.3.1, GHSA-8q59-q68h-6hv4 | reachable | `yaml.load(..., Loader=FullLoader)` |
| py-reach | requests 2.30.0, GHSA-j8r2-6x86-q33q | conditional | `requests.get` reaches the `requests.api.request` trigger; the card's `allow_redirects` condition arrives through `**kwargs`, so no constant decides it |
| py-unreach | pyyaml 5.3.1 | reachable | **over-report**: `safe_load` calls `yaml.load`, a trigger with no `Loader` condition on the card |
| py-unreach | requests 2.30.0 | unreachable | not imported at all; the card's `Session.rebuild_proxies` and `Session.resolve_redirects` resolve to `SessionRedirectMixin`'s methods (reach#89), so the card is complete. A card that stayed partial would still be `unreachable/dependency_not_entered` (reach#88) |
| java-reach | unboundid-ldapsdk 3.2.0, GHSA-qwq9-8rpf-8mp7; vertx-web 3.9.3, GHSA-vjw7-6gfq-6wf5 | reachable | `LDAPConnection.bind`, `StaticHandler.create` |
| java-unreach | same two | unreachable | parses DNs, routes without a static handler |
| npm-transitive-reach | qs 6.7.0 (express 4.17.1 → body-parser 1.19.0 → qs), GHSA-hrpp-h998-j3pp | reachable | `express.urlencoded({ extended: true })`: body-parser's `extendedparser` calls `qs.parse`. The app never requires qs; the chain crosses two dependencies (reach#101) |
| npm-transitive-unreach | same | unreachable | same lockfile, but only `express.static` behind a plain `http` server: no body or query parsing |

The qs card is vuln_rules' `cards/javascript/npm/qs/GHSA-hrpp-h998-j3pp.cards` (vuln_rules#88).

GHSA-6757-jp84-gxfx (pyyaml, fixed in 5.3.1) is in `cards/` and must not apply to 5.3.1.

## Ruby and C# (local sources)

Run `./run-ruby-csharp.sh SOURCE_ROOT [path/to/scanoss-cli]` with Bash and Python 3.
Omit the binary to build from this checkout with Go. The scans run offline; unpack these
sources first, without changing their directory layout:

- `SOURCE_ROOT/gems/{rexml-3.2.5,rails-html-sanitizer-1.4.2,loofah-2.18.0}/lib/` from the gems.
- `SOURCE_ROOT/nuget-sources/Newtonsoft.Json@12.0.3/` containing `JsonConvert.cs` and peers
  from `Src/Newtonsoft.Json` in the JamesNK/Newtonsoft.Json 12.0.3 tag (not a binary NuGet package).
- `SOURCE_ROOT/nuget-sources/FluentAssertions.Json@6.0.0/` containing `JTokenAssertions.cs` and
  peers from `Src/FluentAssertions.Json` in the fluentassertions/fluentassertions.json 6.0.0 tag
  (commit `33c9a0dbd06590b0fb5d02109c5a259b350c0fb0`).

The eleven projects are static-analysis fixtures with reduced lockfiles, not apps to install.
They pair reachable and unreachable calls for REXML, Rails HTML sanitizer → Loofah,
Newtonsoft.Json, and FluentAssertions.Json → Newtonsoft.Json. FluentAssertions.Json 6.0.0
accepts Newtonsoft.Json 10.0.3 or later, so the lockfiles resolve 12.0.3. Its
`JTokenAssertions.BeEquivalentTo(string, ...)` parses the string with `JToken.Parse`;
`HaveCount` does not. The direct negative calls `JsonConvert.ToString(bool)`, which does not
serialize objects. The runner checks the actual components in each positive chain and
requires graphs even for negatives. For REXML 3.3.2 and Newtonsoft.Json 13.0.3,
it requires an explicit `not_affected_version` entry; these cases need no sources.

The selectors in `ruby-csharp-cards/` are test probes, not production assessments.
`ruby-direct-unreach-sec` is the true REXML negative. `ruby-direct-unreach` uses `rexml/text`
alone, so the ideal verdict is `unreachable`. Its path to Document depends on a call that
resolves to several methods, so it is `unknown` with reason `ambiguous_dispatch` and no
call chain: an honest unknown, not a positive. Review any change in this result rather
than accepting it.

## Rust and C (local sources)

From this directory, prepare the inputs once:

1. With Cargo supporting lockfile v4, run
   `cargo fetch --locked --manifest-path projects/rust-transitive-reach/Cargo.toml`.
   Use the same Cargo registry cache (`CARGO_HOME`, default `~/.cargo`) for the benchmark.
2. Extract `cJSON.c` and `cJSON.h` from the DaveGamble/cJSON tag `v1.7.10` to
   `SOURCE_ROOT/c-src/cJSON-1.7.10/`. Preserve original bytes; the runner verifies both SHA-256s.

Run `./run-rust-c.sh SOURCE_ROOT [path/to/scanoss-cli]` with Bash, Python 3, Cargo and
`sha256sum`. Without a binary, Go builds the CLI first. The runner stages both variants in
temporary directories, uses the shared lock and synthetic file matches from the positive
fixtures, and scans offline. It never builds or runs the example apps.

- Rust: only reqwest 0.11.22 is direct. The positive must show a call chain from the app
  through reqwest and hyper 0.14.28 to h2 0.3.22; using a status code alone must not.
  Both require all four relevant graphs, including hyper-tls 0.5.0. This checks the selected
  path, not coverage of every crate in the lock.
- C: the synthetic scan result identifies the vendored copy in both projects. Calling
  `cJSON_Minify` must reach the probe; creating and deleting an object must not. This checks
  native call resolution, not the file matching service. For a live inventory test,
  verify that both vendored files match cJSON 1.7.10 and that `src/main.c` remains
  application code. The earlier minimal entry point also matched third-party code
  and the live positive returned a false negative. Record such a match separately
  instead of accepting it as a negative control.

The probes in `rust-c-cards/` are scoped to these fixture versions. A matched probe is a
reachability expectation, not evidence that a vulnerability is exploitable.

## CMS fragment replay (local worker)

Run `./run-cms.sh SOURCE_ROOT CMS_WORKER` with the Ruby/C# source layout above,
a populated Go module cache for this checkout, and a trusted local worker executable
supporting `mine-graph -ecosystem ... -workspace ... -output ...`. First prepare the
locked npm sources with `(cd projects/npm-transitive-reach && npm ci --ignore-scripts --no-audit --no-fund)`.
The replay itself does not fetch packages or contact a service.

The replay expects a worker built with Reach v0.82.0 and exercises the CLI reader
from Reach v0.80.3. It rejects older producer versions and graph algorithms.

The worker mines seven fresh fragments in a private temporary directory. Before analyzing
any app, the runner checks npm package names and versions, graph counts, schema 1.43,
producer `reach-v0.82.0`, and algorithms `graph-algo-node-23`, `graph-algo-rb-11`,
`graph-algo-cs-5`. It prints producer evidence to stderr and six verdict rows to stdout.
Fragments are removed on exit. To test the fragment checks without the worker or any
fixtures installed, run `go test -count=1 ./cms-replay` from this directory.

The replay uses the Go engine pinned by the CLI with explicit dependency edges, not
manifest discovery or an HTTP API. The positive paths must include body-parser → qs
(Express re-exports the middleware), Rails HTML sanitizer → Loofah, or
FluentAssertions.Json → Newtonsoft.Json. The negatives must resolve the same targets
but have no chains. This checks producer/consumer compatibility, not a UAT deployment.
