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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

const vulnReachFixtures = "../pkg/vulnreach/testdata"

// vulnReach runs `vulnerabilities reach` on a fixture and returns what it wrote to --output.
func vulnReach(t *testing.T, project string, extra ...string) (string, error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out")
	argv := append([]string{"vulnerabilities", "reach", filepath.Join(vulnReachFixtures, project),
		"--rules-dir", filepath.Join(vulnReachFixtures, project, "cards"), "--output", out}, extra...)
	_, _, err := runBare(t, argv...)
	data, _ := os.ReadFile(out)
	return string(data), err
}

func exitCodeOf(err error) int {
	var exit *exitError
	if errors.As(err, &exit) {
		return exit.code
	}
	if err != nil {
		return 1
	}
	return 0
}

// On a Python project with a reachable, an unreachable and an unknown advisory, the table lists
// each verdict with the shortest chain, and --fail-on picks the exit code: reachable fails on
// the reachable advisory, unknown fails on the unknown one too.
func TestVulnReachTable(t *testing.T) {
	out, err := vulnReach(t, "pyproject")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"pypi/pyyaml@5.3.1", "GHSA-test-load", "reachable", "main.load_config -> yaml.load", "GHSA-test-dump", "unreachable", "GHSA-test-markupsafe", "dependency_without_graph"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	if _, err := vulnReach(t, "pyproject", "--fail-on", "reachable"); exitCodeOf(err) != 2 {
		t.Errorf("--fail-on reachable: %v, want exit code 2", err)
	}
	if _, err := vulnReach(t, "pyproject", "--fail-on", "unknown"); exitCodeOf(err) != 2 {
		t.Errorf("--fail-on unknown: %v, want exit code 2", err)
	}
}

// The Go fixture reads its dependency from the module cache GOMODCACHE names, and its only
// advisory that is reachable is the one the project's main calls into.
func TestVulnReachGoJSONAndVEX(t *testing.T) {
	t.Setenv("GOMODCACHE", mustAbs(t, filepath.Join(vulnReachFixtures, "gomodcache")))
	out, err := vulnReach(t, "goproject", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Verdicts []struct{ Advisory, Verdict string }
		Summary  map[string]int
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report.Summary["reachable"] != 1 || report.Summary["unreachable"] != 1 {
		t.Errorf("summary = %v", report.Summary)
	}

	out, err = vulnReach(t, "goproject", "--format", "cyclonedx-vex")
	if err != nil {
		t.Fatal(err)
	}
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(strings.NewReader(out), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatal(err)
	}
	states := map[string]cdx.ImpactAnalysisState{}
	for _, v := range *bom.Vulnerabilities {
		states[v.ID] = v.Analysis.State
	}
	if states["GHSA-test-go-decode"] != cdx.IASExploitable || states["GHSA-test-go-render"] != cdx.IASNotAffected {
		t.Errorf("states = %v", states)
	}
}

// Without the dependency's source the same project is unknown, never unreachable, and
// --fail-on unknown fails the run.
func TestVulnReachWithoutSourceIsUnknown(t *testing.T) {
	t.Setenv("GOMODCACHE", t.TempDir())
	out, err := vulnReach(t, "goproject", "--format", "json", "--fail-on", "unknown")
	if exitCodeOf(err) != 2 {
		t.Errorf("err = %v, want exit code 2", err)
	}
	if strings.Contains(out, `"unreachable"`) || !strings.Contains(out, `"dependency_without_graph"`) {
		t.Errorf("report:\n%s", out)
	}
}

// The rules must come from --rules-dir in this version: --ruleset is not served yet and says so
// with exit code 3, a missing flag and a directory with no cards fail too, and so does online mode.
func TestVulnReachRulesAndModes(t *testing.T) {
	project := filepath.Join(vulnReachFixtures, "pyproject")
	for name, tc := range map[string]struct {
		argv []string
		code int
		want string
	}{
		"ruleset":       {[]string{"--ruleset", "vulnerabilities@latest"}, 3, "not served"},
		"no rules":      {nil, 1, "--rules-dir is required"},
		"empty dir":     {[]string{"--rules-dir", t.TempDir()}, 3, "no vulnerability cards"},
		"online":        {[]string{"--rules-dir", project, "--offline=false"}, 1, "not available yet"},
		"bad format":    {[]string{"--rules-dir", project, "--format", "sarif"}, 1, "unsupported format"},
		"bad fail-on":   {[]string{"--rules-dir", project, "--fail-on", "high"}, 1, "unsupported --fail-on"},
		"both sources":  {[]string{"--rules-dir", project, "--ruleset", "x"}, 1, "exclusive"},
		"bad max-chain": {[]string{"--rules-dir", project, "--max-chains", "0"}, 1, "--max-chains"},
	} {
		_, _, err := runBare(t, append([]string{"vulnerabilities", "reach", project}, tc.argv...)...)
		if err == nil || exitCodeOf(err) != tc.code || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want exit code %d and %q", name, err, tc.code, tc.want)
		}
	}
}

func mustAbs(t *testing.T, path string) string {
	t.Helper()
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}
