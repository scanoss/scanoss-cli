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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/scanoss/scanoss.go/internal/output"
	"github.com/scanoss/scanoss.go/pkg/filter"
	"github.com/scanoss/scanoss.go/pkg/rulesets"
	"github.com/scanoss/scanoss.go/pkg/sbom/depsource"
	"github.com/scanoss/scanoss.go/pkg/vulnreach"
)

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

Verdicts (CycloneDX VEX state in parentheses):
  reachable    a call chain from the project reaches the flaw (exploitable)
  conditional  a chain exists but a condition of the advisory could not be decided (in_triage)
  unreachable  no chain reaches the flaw, and every part of it is in the graph (not_affected,
               justification code_not_reachable)
  unknown      the analysis could not decide, for example a dependency whose source is not on
               this machine; never reported as unreachable (in_triage)
  not_analyzed no card covers the advisory (no VEX statement)

Dependency sources are read from: node_modules (npm), the Go module cache or vendor/, the
project's virtual environment or --python-packages (Python), Cargo's registry source or vendor/
(Rust), and -sources.jar files of the local Maven repository (Java). A dependency whose source
is missing is unknown. A Python project without a lockfile takes the rest of its closure from
its virtual environment: what the declared distributions require there, at the installed
versions. An npm project without a lockfile is read from node_modules/.package-lock.json. Only resolved members and exactly pinned versions are analyzed; a declared range
nothing resolves is listed as not analyzed.

The vulnerability cards come from --rules-dir. Downloading them with --ruleset needs the
server side, which is not available yet.

Examples:
  # Table of verdicts, with a local directory of vulnerability cards
  scanoss-cli vulnerabilities reach ./my-project --rules-dir ./vuln-cards

  # CycloneDX 1.6 VEX, failing the build on a reachable advisory
  scanoss-cli vulnerabilities reach ./my-project --rules-dir ./vuln-cards \
    --format cyclonedx-vex --output vex.json --fail-on reachable

Exit codes: 0 ok, 1 error, 2 a verdict at or above --fail-on, 3 vulnerability cards unavailable.`,
	Args: cobra.ExactArgs(1),
	RunE: runVulnReach,
}

func init() {
	vulnerabilitiesCmd.AddCommand(vulnReachCmd)
	fs := vulnReachCmd.Flags()
	fs.String("rules-dir", "", "Directory of vulnerability card files (required in this version)")
	fs.String("ruleset", "", "Vulnerability ruleset to download, name@version (not served yet: fails)")
	fs.Bool("offline", true, "Analyze on this machine from local dependency sources (the only mode in this version)")
	fs.StringP("format", "f", string(vulnreach.FormatTable), "Output format: table, json, cyclonedx-vex")
	fs.String("fail-on", "", "Exit with code 2 when a verdict is this or more severe: reachable, conditional, unknown")
	fs.Int("max-chains", 5, "Call chains to keep for each advisory")
	fs.StringSlice("python-packages", nil, "Virtual environments or site-packages directories to read installed Python distributions from")
	fs.Bool("include-tests", false, "Also read test files, of the project and of its dependencies")
	fs.StringSlice("toolchain", nil, toolchainFlagHelp)
}

func runVulnReach(cmd *cobra.Command, args []string) error {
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
	if offline, _ := cmd.Flags().GetBool("offline"); !offline {
		return errors.New("--offline=false: the online mode needs the vulnerability reachability API, which is not available yet")
	}
	rulesDir, _ := cmd.Flags().GetString("rules-dir")
	ruleset, _ := cmd.Flags().GetString("ruleset")
	if rulesDir == "" && ruleset == "" {
		return usageError(cmd, "--rules-dir is required: vulnerability rulesets are not served yet")
	}
	if ruleset != "" && rulesDir != "" {
		return usageError(cmd, "--ruleset and --rules-dir are exclusive")
	}
	maxChains, _ := cmd.Flags().GetInt("max-chains")
	if maxChains < 1 {
		return usageError(cmd, "--max-chains must be at least 1")
	}
	pythonDirs, _ := cmd.Flags().GetStringSlice("python-packages")
	includeTests, _ := cmd.Flags().GetBool("include-tests")
	outputFile, _ := cmd.Flags().GetString("output")

	root, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return fmt.Errorf("path is not a directory: %s", args[0])
	}

	cards, release, err := vulnreach.LoadCards(cmd.Context(), vulnreach.Rules{Dir: rulesDir, Ruleset: ruleset})
	if err != nil {
		if vulnreach.IsRulesUnavailable(err) {
			return &exitError{code: rulesets.ExitCode, err: err}
		}
		return err
	}
	defer release()
	infof("Vulnerability cards: %d", len(cards.Cards))

	closure, err := resolveClosure(cmd, root)
	if err != nil {
		return err
	}
	sources := vulnreach.SourceOptions{PythonDirs: pythonDirs}
	closure = vulnreach.CompleteFromInstalled(root, closure, sources)
	infof("Dependencies resolved: %d (not analyzed: %d)", len(closure.Dependencies), len(closure.Skipped))

	ctx, cancel := createCancellableContext()
	defer cancel()
	report, err := vulnreach.Analyze(ctx, root, closure, vulnreach.Options{
		Cards: cards, MaxChains: maxChains, IncludeTests: includeTests,
		Sources: sources,
	})
	if err != nil {
		return err
	}
	out, err := vulnreach.Render(report, format, filepath.Base(root))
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
