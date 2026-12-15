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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	engine "github.com/scanoss/reach/vulnreach"

	"github.com/scanoss/scanoss.go/pkg/vulnreach"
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
	if states["GHSA-test-go-decode"] != cdx.IASInTriage || states["GHSA-test-go-render"] != cdx.IASInTriage {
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

// The rules come from --rules-dir or, with none, from the ruleset the API serves, which needs a
// key (exit code 3 without one). A directory with no cards fails too, and so does online mode
// against the default endpoint without a key.
func TestVulnReachRulesAndModes(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SCANOSS_API_KEY", "")
	project := filepath.Join(vulnReachFixtures, "pyproject")
	for name, tc := range map[string]struct {
		argv []string
		code int
		want string
	}{
		"ruleset":       {[]string{"--ruleset", "vuln-cards@latest"}, 3, "API key required"},
		"no rules":      {nil, 3, "API key required"},
		"empty dir":     {[]string{"--rules-dir", t.TempDir()}, 3, "no vulnerability cards"},
		"online no key": {[]string{"--rules-dir", project, "--offline=false"}, 1, "API key required"},
		"fallback flag": {[]string{"--rules-dir", project, "--no-offline-fallback"}, 1, "needs --offline=false"},
		"bad format":    {[]string{"--rules-dir", project, "--format", "sarif"}, 1, "unsupported format"},
		"bad fail-on":   {[]string{"--rules-dir", project, "--fail-on", "high"}, 1, "unsupported --fail-on"},
		"both sources":  {[]string{"--rules-dir", project, "--ruleset", "x"}, 1, "exclusive"},
		"bad max-chain": {[]string{"--rules-dir", project, "--max-chains", "0"}, 1, "--max-chains"},
		"cache flag":    {[]string{"--rules-dir", project, "--no-cache"}, 1, "--no-cache"},
	} {
		_, _, err := runBare(t, append([]string{"vulnerabilities", "reach", project}, tc.argv...)...)
		if err == nil || exitCodeOf(err) != tc.code || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want exit code %d and %q", name, err, tc.code, tc.want)
		}
	}
}

// --offline=false posts the closure and the call sites to --api-url with --api-key, and the
// verdicts it gets back are rendered and checked against --fail-on like the offline ones. The
// server says it has no data for PyYAML, which is then answered here: reachable, with its chain.
func TestVulnReachOnline(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var requests int
	var key, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/vulnerabilities/reachability/application" {
			// The known advisories lookup: this server has none, and the run goes on without.
			http.NotFound(w, r)
			return
		}
		requests++
		key, path = r.Header.Get("x-api-key"), r.URL.Path
		var req engine.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.SchemaVersion != "1" || req.CallSites == nil {
			t.Errorf("request: %+v, %v", req, err)
		}
		var deps []engine.DependencyDTO
		for _, d := range req.Dependencies {
			dto := engine.DependencyDTO{Purl: d.Purl, Version: d.Version, Direct: d.Direct, InfoCode: engine.InfoReady, Advisories: []engine.AdvisoryVerdict{}}
			if strings.HasSuffix(d.Purl, "pyyaml") {
				dto.InfoCode = engine.InfoNoInfo
			}
			deps = append(deps, dto)
		}
		_ = json.NewEncoder(w).Encode(engine.Response{SchemaVersion: "1", VulnRulesVersion: "vulnerabilities@v9", Dependencies: deps,
			InfoCode: engine.InfoReady, Status: engine.OKStatus(engine.InfoReady)})
	}))
	defer srv.Close()

	out, err := vulnReach(t, "pyproject", "--offline=false", "--api-url", srv.URL, "--api-key", "s3cret", "--format", "json", "--fail-on", "reachable")
	if exitCodeOf(err) != 2 {
		t.Errorf("err = %v, want exit code 2", err)
	}
	if requests != 1 || key != "s3cret" || path != "/v3/vulnerabilities/reachability/application" {
		t.Errorf("requests = %d, key = %q, path = %q", requests, key, path)
	}
	var report struct {
		Verdicts []struct{ Advisory, Verdict string }
		Summary  map[string]int
		Rules    string `json:"vuln_rules_version"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	if report.Summary["reachable"] != 1 || report.Summary["unreachable"] != 1 || report.Rules != "vulnerabilities@v9" {
		t.Errorf("report = %+v", report)
	}

	// Without the fallback PyYAML stays unknown, and --fail-on unknown fails on it.
	out, err = vulnReach(t, "pyproject", "--offline=false", "--no-offline-fallback", "--api-url", srv.URL, "--format", "json", "--fail-on", "unknown")
	if exitCodeOf(err) != 2 || strings.Contains(out, `"reachable"`) || !strings.Contains(out, `"dependency_without_graph"`) {
		t.Errorf("no fallback: %v\n%s", err, out)
	}

	// A server that refuses the request is an error, not a clean report.
	refuse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(engine.ErrorResponse(engine.InfoInvalidRequest, "dependencies: empty"))
	}))
	defer refuse.Close()
	if _, err := vulnReach(t, "pyproject", "--offline=false", "--api-url", refuse.URL); err == nil || !strings.Contains(err.Error(), "INVALID_REQUEST") {
		t.Errorf("refused: %v", err)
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

// --scan-results adds the C and C++ copies it finds; copies no card covers and that the scan lists
// no advisory for add nothing, so a Python project's report is the same with it as without. An
// empty scan result (`{}`, stored when no file went to SCANOSS) is an empty inventory. A file that
// is not a scan result fails the command.
func TestVulnReachScanResults(t *testing.T) {
	without, err := vulnReach(t, "pyproject", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	with, err := vulnReach(t, "pyproject", "--format", "json", "--scan-results", filepath.Join(vulnReachFixtures, "scanresults", "vendored-lz4.json"))
	if err != nil {
		t.Fatal(err)
	}
	if with != without {
		t.Errorf("--scan-results changed the report:\nwith:\n%s\nwithout:\n%s", with, without)
	}
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	withEmpty, err := vulnReach(t, "pyproject", "--format", "json", "--scan-results", empty)
	if err != nil {
		t.Fatalf("an empty scan result: %v", err)
	}
	if withEmpty != without {
		t.Errorf("an empty scan result changed the report:\nwith:\n%s\nwithout:\n%s", withEmpty, without)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"hello": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vulnReach(t, "pyproject", "--scan-results", bad); err == nil || !strings.Contains(err.Error(), "--scan-results") {
		t.Errorf("a file that is not a scan result: %v, want a --scan-results error", err)
	}
	if _, err := vulnReach(t, "pyproject", "--scan-results", filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a missing file: no error")
	}
}

// A C application vendoring lz4: with its scan results, the copy is analyzed and the decoder the
// application calls is reachable; the zlib copy's advisory has no card.
func TestVulnReachScanResultsNative(t *testing.T) {
	native := filepath.Join(vulnReachFixtures, "native")
	out := filepath.Join(t.TempDir(), "out")
	_, _, err := runBare(t, "vulnerabilities", "reach", filepath.Join(native, "app"), "--rules-dir", filepath.Join(native, "cards"),
		"--scan-results", filepath.Join(native, "app.scan.json"), "--format", "json", "--output", out)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Verdicts []engine.AdvisoryVerdict `json:"verdicts"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, v := range report.Verdicts {
		got[v.Purl+" "+v.Advisory] = string(v.Verdict) + " " + v.Reason
	}
	want := map[string]string{
		"pkg:github/lz4/lz4 CVE-2021-3520":      "reachable ",
		"pkg:github/madler/zlib CVE-2022-37434": "not_analyzed no_card",
	}
	if len(got) != len(want) {
		t.Errorf("verdicts = %v, want %v", got, want)
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: %q, want %q", k, got[k], w)
		}
	}
}

// The report names the local cards' release only when no verdict came from the server: the
// server's verdicts come from cards it did not name.
func TestStampRulesVersion(t *testing.T) {
	origin := vulnreach.CardsOrigin{Name: "vuln-cards", Version: "v0.1.54"}
	for name, tc := range map[string]struct {
		report vulnreach.Report
		want   string
	}{
		"offline":           {vulnreach.Report{}, "v0.1.54"},
		"server named it":   {vulnreach.Report{VulnRulesVersion: "v0.1.60", Online: &vulnreach.OnlineStats{ServerDependencies: 3}}, "v0.1.60"},
		"server unnamed":    {vulnreach.Report{Online: &vulnreach.OnlineStats{ServerDependencies: 3}}, ""},
		"all answered here": {vulnreach.Report{Online: &vulnreach.OnlineStats{LocalDependencies: 3}}, "v0.1.54"},
	} {
		stampRulesVersion(&tc.report, origin)
		if tc.report.VulnRulesVersion != tc.want {
			t.Errorf("%s: %q, want %q", name, tc.report.VulnRulesVersion, tc.want)
		}
	}
}

func TestVulnReachTimings(t *testing.T) {
	project := filepath.Join(vulnReachFixtures, "pyproject")
	out := filepath.Join(t.TempDir(), "report")
	args := []string{"vulnerabilities", "reach", project, "--rules-dir", filepath.Join(project, "cards"),
		"--format", "json", "--output", out, "--api-key", "private-value", "--offline"}
	const prefix = "SCANOSS_REACH_TIMINGS "
	t.Setenv("SCANOSS_REACH_TIMINGS", "")
	_, stderr, err := runBare(t, args...)
	if err != nil || strings.Contains(stderr, prefix) {
		t.Fatalf("unexpected default timing output or error: %v", err)
	}
	before, err := os.ReadFile(out)
	if err != nil || !json.Valid(before) {
		t.Fatalf("missing JSON report: %v", err)
	}
	t.Setenv("SCANOSS_REACH_TIMINGS", "1")
	checkTiming := func(stderr string) map[string]int64 {
		t.Helper()
		if strings.Count(stderr, prefix) != 1 {
			t.Fatalf("expected one timing record")
		}
		_, rest, _ := strings.Cut(stderr, prefix)
		line, _, _ := strings.Cut(rest, "\n")
		var times map[string]int64
		if err := json.Unmarshal([]byte(line), &times); err != nil || len(times) != 6 {
			t.Fatal("invalid timing record")
		}
		for _, k := range []string{"fetch_ms", "parse_ms", "resolve_ms", "analyze_ms", "render_ms", "total_ms"} {
			if ms, ok := times[k]; !ok || ms < 0 || ms > times["total_ms"] {
				t.Fatalf("missing or invalid %s", k)
			}
		}
		return times
	}
	_, stderr, err = runBare(t, args...)
	if err != nil {
		t.Fatal(err)
	}
	if checkTiming(stderr)["fetch_ms"] != 0 {
		t.Fatal("local cards should not require a fetch")
	}
	if after, err := os.ReadFile(out); err != nil || string(before) != string(after) {
		t.Fatalf("enabling timings changed the report: %v", err)
	}
	args[4] = t.TempDir()
	_, stderr, err = runBare(t, args...)
	if exitCodeOf(err) != 3 {
		t.Fatalf("empty cards exit: %v", err)
	}
	times := checkTiming(stderr)
	// Resolution runs before rule selection and may take a measurable time.
	if times["analyze_ms"] != 0 || times["render_ms"] != 0 {
		t.Fatal("unexpected work after a rules error")
	}
}

func TestVulnReachLoadsOnlyProjectLanguages(t *testing.T) {
	want, err := vulnReach(t, "pyproject", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.CopyFS(filepath.Join(dir, "python", "pypi"), os.DirFS(filepath.Join(vulnReachFixtures, "pyproject", "cards", "python"))); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "javascript", "npm")
	if err := os.MkdirAll(other, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "broken.cards"), []byte("rules: ["), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := vulnReach(t, "pyproject", "--format", "json", "--rules-dir", dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatal("language selection changed the Python report")
	}
	// A decodable but invalid rule is reported only when its tree is loaded.
	invalid := []byte("format: scanoss-cards/3\nrules:\n  vuln.X:\n    purl: pkg:pypi/x\ncards: []\n")
	path := filepath.Join(other, "broken.cards")
	if err := os.WriteFile(path, invalid, 0600); err != nil {
		t.Fatal(err)
	}
	for _, selected := range []bool{false, true} {
		if selected {
			if err := os.Rename(path, filepath.Join(dir, "python", "pypi", "broken.cards")); err != nil {
				t.Fatal(err)
			}
		}
		out, err := vulnReach(t, "pyproject", "--format", "json", "--rules-dir", dir)
		if err != nil {
			t.Fatal(err)
		}
		var report vulnreach.Report
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatal(err)
		}
		if (len(report.InvalidCards) > 0) != selected {
			t.Fatalf("selected=%t, invalid_cards=%v", selected, report.InvalidCards)
		}
	}
}
