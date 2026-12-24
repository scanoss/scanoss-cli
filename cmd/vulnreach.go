// SPDX-License-Identifier: MIT
/*
 * Copyright (c) 2026, SCANOSS
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

package cmd

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/scanoss/scanoss.go/internal/output"
	"github.com/scanoss/scanoss.go/pkg/filter"
	"github.com/scanoss/scanoss.go/pkg/rulesets"
	"github.com/scanoss/scanoss.go/pkg/sbom/depsource"
	"github.com/scanoss/scanoss.go/pkg/vulnreach"
)

// onlineTimeout bounds the reachability request, body transfer included.
const onlineTimeout = 15 * time.Minute

var vulnReachCmd = &cobra.Command{
	Use:   "reach <path>",
	Short: "Decide whether a project reaches the vulnerable code of its dependencies",
	Long: `The reach command answers, for each advisory that affects a dependency of the project:
does the project's code reach the vulnerable code, and under which conditions?

It resolves the dependencies and their versions, keeps the vulnerability cards whose package
and affected versions match, builds the call graph of the project and of the dependency
sources found on this machine, and stitches them. Dependencies come from lockfiles; a go.mod
or pom.xml is resolved with go or mvn when they are on PATH (see --toolchain), which may reach
the module proxy or your Maven repositories. With --toolchain none nothing is downloaded or
run.

Verdicts:
  reachable    a call chain from the project reaches a target on the card
  conditional  a chain exists but a condition of the advisory could not be decided, or is
               decided not met
  unreachable  the analysis found no call chain to the vulnerable functions
  unknown      the analysis could not decide, for example a dependency whose source is not on
               this machine
  not_analyzed no function-level analysis was available

CycloneDX VEX reports analyzed advisories as in_triage and keeps the verdict in
scanoss:reachability. Reachability alone does not establish whether the project is
affected. A not_analyzed advisory has no VEX statement.

Dependency sources are read from: node_modules (npm), the Go module cache or vendor/, the
project's virtual environment or --python-packages (Python), Cargo's registry source or vendor/
(Rust), and -sources.jar files of the local Maven repository (Java). A dependency whose source
is missing is unknown. C and C++ components come from --scan-results: the pkg:github components a
SCANOSS scan matched by whole files in the project tree (e.g. lz4 vendored under third_party/lz4),
at the version the scan gave. When the scan's top match of a vendored file is the project's own
repository, the later match that names the copy is taken; a file that looks vendored and that no
match attributes is reported as "vendored component not attributed". Each copy is a component of its own, the project is its tree without
the copies, and calls link by symbol name. They are always analyzed on this machine, also with
--offline=false. A copy seen only in
snippets gets no verdict; when the cards hold the forms of a fix (C, C++ and Go), the report says
whether the copied functions have the vulnerable code or the fix. A Python project without a lockfile takes the rest of its closure from
its virtual environment: what the declared distributions require there, at the installed
versions. An npm project without a lockfile is read from node_modules/.package-lock.json. Only resolved members and exactly pinned versions are analyzed; a declared range
nothing resolves is listed as not analyzed.

The vulnerability cards come from --rules-dir, or from the ruleset the SCANOSS API serves
(--ruleset, default vuln-cards@latest; needs an API key: --api-key, SCANOSS_API_KEY or
"config set api_key").

Modes:
  --offline (default)    everything is decided on this machine, from the dependency sources
                         found here.
  --offline=false        the dependencies and the call sites of your code (never the source) are
                         sent to the SCANOSS API (--api-url, --api-key), which holds the call
                         graphs of published dependency versions and answers for them. The
                         dependencies it holds no data for are decided on this machine as
                         above, and so are those whose server graph is outdated (graph_stale:
                         mined by an older analyzer than the server answers from);
                         --no-offline-fallback leaves them unknown instead. The cards
                         are still loaded, for that local answer. The online endpoint is not in
                         production yet: use it against an API that serves it.

Examples:
  # Table of verdicts, with a local directory of vulnerability cards
  scanoss-cli vulnerabilities reach ./my-project --rules-dir ./vuln-cards

  # With the cards the API serves, failing the build on a reachable advisory
  scanoss-cli vulnerabilities reach ./my-project --api-key $SCANOSS_API_KEY --fail-on reachable

  # CycloneDX 1.6 VEX, the API answering for the dependencies it knows
  scanoss-cli vulnerabilities reach ./my-project --offline=false --format cyclonedx-vex \
    --output vex.json

Exit codes: 0 ok, 1 error, 2 a verdict at or above --fail-on, 3 vulnerability cards unavailable.`,
	Args: cobra.ExactArgs(1),
	RunE: runVulnReach,
}

func init() {
	vulnerabilitiesCmd.AddCommand(vulnReachCmd)
	fs := vulnReachCmd.Flags()
	fs.String("rules-dir", "", "Directory of vulnerability card files (default: download the ruleset)")
	fs.String("ruleset", "", "Vulnerability ruleset to download, name@version (default vuln-cards@latest; needs an API key)")
	fs.Bool("offline", true, "Analyze on this machine from local dependency sources; --offline=false asks the SCANOSS API (--api-url, --api-key) first and sends it the dependencies and your call sites, never source")
	fs.Bool("no-offline-fallback", false, "With --offline=false: do not analyze locally the dependencies the API holds no data for; report them unknown (dependency_without_graph, or graph_stale when the server's graph is outdated)")
	fs.StringP("format", "f", string(vulnreach.FormatTable), "Output format: table, json, cyclonedx-vex")
	fs.String("fail-on", "", "Exit with code 2 when a verdict is this or more severe: reachable, conditional, unknown")
	fs.Int("max-chains", 5, "Call chains to keep for each advisory")
	fs.StringSlice("python-packages", nil, "Virtual environments or site-packages directories to read installed Python distributions from")
	fs.Bool("include-tests", false, "Also read test files, of the project and of its dependencies")
	fs.Bool("all", false, "List every verdict in the table: by default, when there are many, undecided ones are counted by reason")
	fs.Bool("no-cache", false, "Download the vulnerability cards again and refresh the cache")
	fs.StringSlice("toolchain", nil, toolchainFlagHelp)
	fs.String("scan-results", "", "SCANOSS scan result of the project (v3 JSON, or scan --format raw): the C and C++ components (pkg:github) copied into its tree, by file match, are analyzed on this machine")
}

func runVulnReach(cmd *cobra.Command, args []string) error {
	var loading vulnreach.CardLoadTimings
	var resolve, analyze, render time.Duration
	if os.Getenv("SCANOSS_REACH_TIMINGS") == "1" {
		started := time.Now()
		defer func() {
			// Keep the worker protocol numeric. Paths, grants and errors must never appear here.
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), `SCANOSS_REACH_TIMINGS {"fetch_ms":%d,"parse_ms":%d,"resolve_ms":%d,"analyze_ms":%d,"render_ms":%d,"total_ms":%d}`+"\n",
				loading.Fetch.Milliseconds(), loading.Parse.Milliseconds(), resolve.Milliseconds(), analyze.Milliseconds(), render.Milliseconds(), time.Since(started).Milliseconds())
		}()
	}

	formatFlag, _ := cmd.Flags().GetString("format")
	format, err := vulnreach.ParseFormat(formatFlag)
	if err != nil {
		return usageError(cmd, "%v", err)
	}
	failOnFlag, _ := cmd.Flags().GetString("fail-on")
	failOn, err := vulnreach.ParseFailOn(failOnFlag)
	if err != nil {
		return usageError(cmd, "%v", err)
	}
	offline, _ := cmd.Flags().GetBool("offline")
	noFallback, _ := cmd.Flags().GetBool("no-offline-fallback")
	if offline && noFallback {
		return usageError(cmd, "--no-offline-fallback needs --offline=false")
	}
	rulesDir, _ := cmd.Flags().GetString("rules-dir")
	ruleset, _ := cmd.Flags().GetString("ruleset")
	if ruleset != "" && rulesDir != "" {
		return usageError(cmd, "--ruleset and --rules-dir are exclusive")
	}
	if noCache, _ := cmd.Flags().GetBool("no-cache"); noCache && rulesDir != "" {
		return usageError(cmd, "--no-cache applies to downloaded cards, not to --rules-dir")
	}
	maxChains, _ := cmd.Flags().GetInt("max-chains")
	if maxChains < 1 {
		return usageError(cmd, "--max-chains must be at least 1")
	}
	pythonDirs, _ := cmd.Flags().GetStringSlice("python-packages")
	includeTests, _ := cmd.Flags().GetBool("include-tests")
	outputFile, _ := cmd.Flags().GetString("output")
	scanResults, _ := cmd.Flags().GetString("scan-results")

	root, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return fmt.Errorf("path is not a directory: %s", args[0])
	}

	var scan vulnreach.ScanInventory
	if scanResults != "" {
		if scan, err = readScanInstances(scanResults); err != nil {
			return err
		}
	}

	api, err := apiConfig(cmd)
	if err != nil {
		return err
	}
	var client *vulnreach.Client
	if !offline {
		onlineCfg := api
		if onlineCfg.Timeout == 0 {
			// The call sites of a large project make a large request, and the answer carries chains.
			onlineCfg.Timeout = onlineTimeout
		}
		if client, err = vulnreach.NewClient(onlineCfg); err != nil {
			return err
		}
	}
	started := time.Now()
	closure, err := resolveClosure(cmd, root)
	if err != nil {
		resolve = time.Since(started)
		return err
	}
	sources := vulnreach.SourceOptions{PythonDirs: pythonDirs}
	closure = vulnreach.CompleteFromInstalled(root, closure, sources)
	closure, sources.Instances = vulnreach.WithInstances(closure, scan.Instances)
	resolve = time.Since(started)
	infof("Dependencies resolved: %d (not analyzed: %d)", len(closure.Dependencies), len(closure.Skipped))
	if len(sources.Instances) > 0 {
		infof("C and C++ components copied into the tree, analyzed on this machine: %d", len(sources.Instances))
	}

	noCache, _ := cmd.Flags().GetBool("no-cache")
	cards, origin, release, err := vulnreach.LoadCardsTimed(cmd.Context(), vulnreach.Rules{Languages: closure.CardLanguages(), Dir: rulesDir, Ruleset: ruleset, API: api, NoCache: noCache}, &loading)
	if err != nil {
		if vulnreach.IsRulesUnavailable(err) {
			return &exitError{code: rulesets.ExitCode, err: err}
		}
		return err
	}
	defer release()
	infof("Vulnerability cards: %d (%s)", len(cards.Cards), origin)

	ctx, cancel := createCancellableContext()
	defer cancel()
	analysis := vulnreach.Options{Cards: cards, MaxChains: maxChains, IncludeTests: includeTests, Sources: sources, KnownAdvisories: scan.Advisories}
	var report *vulnreach.Report
	started = time.Now()
	if offline {
		report, err = vulnreach.Analyze(ctx, root, closure, analysis)
	} else {
		report, err = vulnreach.AnalyzeOnline(ctx, root, closure, analysis, vulnreach.OnlineOptions{Client: client, NoOfflineFallback: noFallback})
	}
	if err == nil {
		report.CopiedCode, err = vulnreach.JudgeCopied(root, scan.Flagged, origin)
		vulnreach.TraceCopied(root, report.CopiedCode, maxChains, includeTests)
	}
	analyze = time.Since(started)
	if err != nil {
		return err
	}
	stampRulesVersion(report, origin)
	if st := report.Online; st != nil {
		infof("Dependencies answered by the API: %d, on this machine: %d, without data: %d", st.ServerDependencies, st.LocalDependencies, st.WithoutData)
	}
	report.ListAll, _ = cmd.Flags().GetBool("all")
	started = time.Now()
	out, err := vulnreach.Render(report, format, filepath.Base(root))
	render = time.Since(started)
	if err != nil {
		return err
	}
	w, err := output.NewWriter(outputFile)
	if err != nil {
		return err
	}
	defer func() { _ = w.Close() }()
	if err := w.Write(strings.TrimRight(out, "\n") + "\n"); err != nil {
		return err
	}
	if failOn != "" {
		if n := failOn.Count(report); n > 0 {
			return &exitError{code: 2, err: fmt.Errorf("vulnerabilities reach: %d verdict(s) at or above %s", n, failOn)}
		}
	}
	return nil
}

// resolveClosure reads the dependency files under root as "dependencies" does without the API:
// lockfiles become a graph, manifests no lockfile covers are parsed flat.
func resolveClosure(cmd *cobra.Command, root string) (vulnreach.Closure, error) {
	s, err := resolveSettings("", root)
	if err != nil {
		return vulnreach.Closure{}, fmt.Errorf("error loading settings: %w", err)
	}
	res, err := filter.Collect(root, dependencyCollectOptions(s))
	if err != nil {
		return vulnreach.Closure{}, fmt.Errorf("failed to collect files: %w", err)
	}
	files := depsource.Select(res.Files)
	if len(files) == 0 {
		warnf("no dependency manifest or lockfile found under %s", root)
	}
	opts, err := depsourceOptions(cmd)
	if err != nil {
		return vulnreach.Closure{}, usageError(cmd, "%v", err)
	}
	inv, failed := depsource.Inventory(cmd.Context(), root, files, opts)
	for path, readErr := range failed {
		warnf("failed to read %s: %v", path, readErr)
	}
	return vulnreach.ClosureOf(inv), nil
}

// readScanInstances reads the scan result and reports the component copies it finds in the
// project tree. The pkg:github ones are analyzed as C and C++ components (the native group).
func readScanInstances(file string) (vulnreach.ScanInventory, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return vulnreach.ScanInventory{}, fmt.Errorf("--scan-results: %w", err)
	}
	inv, err := vulnreach.ReadScanResults(data)
	if err != nil {
		return vulnreach.ScanInventory{}, fmt.Errorf("--scan-results %s: %w", file, err)
	}
	scan := vulnreach.InstancesOf(inv)
	infof("Components copied into the project (scan results): %d, flagged: %d", len(scan.Instances), len(scan.Flagged))
	if scan.NoMatchOrder {
		warnf("--scan-results %s records no match order (a raw inventory from before match_index): forks and mirrors of a copy may be listed as copies", file)
	}
	for _, in := range scan.Instances {
		slog.Debug("component copy", "purl", in.Purl, "version", in.Version, "root", in.Root, "files", len(in.Files), "match_kinds", strings.Join(in.MatchKinds, ","))
	}
	for _, f := range scan.Unattributed {
		warnf("vendored component not attributed: %s (the scan matched it only to %s, the project itself; its advisories are not checked)", f.Path, f.Host)
	}
	for _, f := range scan.Flagged {
		slog.Debug("component flagged", "purl", f.Purl, "version", f.Version, "reason", f.Reason, "files", len(f.Files))
	}
	return scan, nil
}

// stampRulesVersion names in the report the release of the cards this machine read, when every
// verdict came from them: offline, or online when the server answered no dependency. The
// server's verdicts come from its own cards, which only the server can name.
func stampRulesVersion(report *vulnreach.Report, origin vulnreach.CardsOrigin) {
	if report.VulnRulesVersion == "" && (report.Online == nil || report.Online.ServerDependencies == 0) {
		report.VulnRulesVersion = origin.Version
	}
}
