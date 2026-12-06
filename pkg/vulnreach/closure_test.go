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

package vulnreach

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/scanoss/reach/appreach"
	engine "github.com/scanoss/reach/vulnreach"

	"github.com/scanoss/scanoss.go/pkg/sbom"
)

func comp(purl, version string, matchType string) sbom.Component {
	return sbom.Component{Purl: purl, Version: version, Scope: sbom.ScopeDeclared,
		Evidence: []sbom.FileEvidence{{Path: "manifest", MatchType: matchType}}}
}

// writeCard writes a vulnerability card file and returns its directory.
func writeCards(t *testing.T, cards map[string]string) *engine.CardSet {
	t.Helper()
	dir := t.TempDir()
	for name, body := range cards {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set, err := engine.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Invalid) != 0 {
		t.Fatalf("invalid cards: %v", set.Invalid)
	}
	return set
}

func card(advisory, purl, affected string) string {
	return `format: scanoss-cards/3
rules:
  vuln.` + advisory + `:
    severity: HIGH
    message: test
    purl: ` + purl + `
    affected: ` + affected + `
    targets:
      - {function: "pkg.vulnerable", role: root_cause}
    vuln:
      id: ` + advisory + `
cards: []
`
}

// The closure takes versions from lockfile members, marks the declared ones direct, carries the
// lockfile's edges as Requires, and leaves out local packages.
func TestClosureOf(t *testing.T) {
	inv := sbom.Inventory{
		Components: []sbom.Component{
			comp("pkg:npm/express", "4.19.2", "declared"),
			comp("pkg:npm/qs", "6.11.0", "transitive"),
			comp("pkg:npm/body-parser", "1.20.1", "transitive"),
			{Purl: "pkg:npm/workspace-member", Version: "1.0.0", Local: true, Evidence: []sbom.FileEvidence{{MatchType: "declared"}}},
		},
		Dependencies: []sbom.DependencyRoot{{Edges: []sbom.DependencyEdge{
			{From: "pkg:npm/express@4.19.2", To: "pkg:npm/body-parser@1.20.1"},
			{From: "pkg:npm/body-parser@1.20.1", To: "pkg:npm/qs@6.11.0"},
			{From: "pkg:npm/body-parser@1.20.1", To: "pkg:npm/qs@6.11.0"},
		}}},
	}
	got := ClosureOf(inv)
	want := []appreach.Dependency{
		{Purl: "pkg:npm/body-parser", Version: "1.20.1", Requires: []string{"pkg:npm/qs"}},
		{Purl: "pkg:npm/express", Version: "4.19.2", Direct: true, Requires: []string{"pkg:npm/body-parser"}},
		{Purl: "pkg:npm/qs", Version: "6.11.0"},
	}
	if !reflect.DeepEqual(got.Dependencies, want) {
		t.Errorf("dependencies = %+v\nwant %+v", got.Dependencies, want)
	}
	if len(got.Skipped) != 0 {
		t.Errorf("skipped = %+v", got.Skipped)
	}
}

// A range no lockfile pins is skipped, not guessed; a range beside the pin of the same package
// is covered by the pin; a second version of a package is skipped, the declared one kept.
func TestClosureOfSkips(t *testing.T) {
	inv := sbom.Inventory{Components: []sbom.Component{
		comp("pkg:pypi/requests", ">=2.0", "declared"),
		comp("pkg:npm/lodash", "^4.17.0", "declared"),
		comp("pkg:npm/lodash", "4.17.21", "transitive"),
		comp("pkg:maven/org.x/a", "${a.version}", "declared"),
		comp("pkg:golang/example.com/m", "v1.2.0", "transitive"),
		comp("pkg:golang/example.com/m", "v1.3.0", "declared"),
		comp("pkg:pypi/pyyaml", "5.3.1", "declared"),
	}}
	got := ClosureOf(inv)
	var deps []string
	for _, d := range got.Dependencies {
		deps = append(deps, d.Purl+"@"+d.Version)
	}
	if want := []string{"pkg:golang/example.com/m@v1.3.0", "pkg:npm/lodash@4.17.21", "pkg:pypi/pyyaml@5.3.1"}; !reflect.DeepEqual(deps, want) {
		t.Errorf("dependencies = %v, want %v", deps, want)
	}
	wantSkipped := []Skipped{
		{Purl: "pkg:golang/example.com/m", Version: "v1.2.0", Reason: SkipVersionConflict},
		{Purl: "pkg:maven/org.x/a", Version: "${a.version}", Reason: SkipUnpinned},
		{Purl: "pkg:pypi/requests", Version: ">=2.0", Reason: SkipUnpinned},
	}
	if !reflect.DeepEqual(got.Skipped, wantSkipped) {
		t.Errorf("skipped = %+v\nwant %+v", got.Skipped, wantSkipped)
	}
}

func TestIsPinned(t *testing.T) {
	for v, want := range map[string]bool{"1.2.3": true, "v1.2.3": true, "5.3.1": true, "1.0.0-rc.1": true, "2.0.0+incompatible": true,
		"": false, "^1.2": false, "~1": false, ">=2": false, "1.*": false, "latest": false, "[1.0,2.0)": false, "${v}": false, "1.0 || 2.0": false} {
		if got := isPinned(v); got != want {
			t.Errorf("isPinned(%q) = %v", v, got)
		}
	}
}

// Select keeps a dependency whose version a card's ranges contain; it drops one at a fixed
// version, one with no card, and keeps a card whose range cannot be decided, which can never
// end unreachable.
func TestSelect(t *testing.T) {
	cards := writeCards(t, map[string]string{
		"pyyaml/GHSA-a.cards":   card("GHSA-a", "pkg:pypi/pyyaml", `[{introduced: "0", fixed: "5.4"}]`),
		"requests/GHSA-b.cards": card("GHSA-b", "pkg:pypi/requests", `[{introduced: "0", fixed: "2.31.0"}]`),
		"flask/GHSA-c.cards":    card("GHSA-c", "pkg:pypi/flask", `[{type: GIT, introduced: "abc"}]`),
	})
	deps := []appreach.Dependency{
		{Purl: "pkg:pypi/flask", Version: "2.0.0", Direct: true},
		{Purl: "pkg:pypi/pyyaml", Version: "5.3.1", Direct: true},
		{Purl: "pkg:pypi/requests", Version: "2.31.0"},
		{Purl: "pkg:pypi/six", Version: "1.16.0"},
	}
	got := Select(deps, cards)
	var names []string
	for _, c := range got {
		names = append(names, c.Dependency.Purl)
	}
	if want := []string{"pkg:pypi/flask", "pkg:pypi/pyyaml"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("selected = %v, want %v", names, want)
	}
	if len(got[0].Undecided) != 1 || len(got[0].InRange) != 0 {
		t.Errorf("flask: %+v", got[0])
	}
	if len(got[1].InRange) != 1 || got[1].InRange[0].Advisory != "GHSA-a" {
		t.Errorf("pyyaml: %+v", got[1])
	}
}

// The graphs needed are the candidates and the dependencies leading to them.
func TestGraphsNeeded(t *testing.T) {
	deps := []appreach.Dependency{
		{Purl: "pkg:npm/a", Direct: true, Requires: []string{"pkg:npm/b", "pkg:npm/x"}},
		{Purl: "pkg:npm/b", Requires: []string{"pkg:npm/c"}},
		{Purl: "pkg:npm/c"},
		{Purl: "pkg:npm/x"},
		{Purl: "pkg:npm/y", Direct: true, Requires: []string{"pkg:npm/x"}},
	}
	got := GraphsNeeded(deps, []Candidate{{Dependency: deps[2]}})
	if want := []string{"pkg:npm/a", "pkg:npm/b", "pkg:npm/c"}; !reflect.DeepEqual(got, want) {
		t.Errorf("graphs needed = %v, want %v", got, want)
	}
}

// A skipped dependency with a card is unknown with the reason it was skipped.
func TestSkippedVerdicts(t *testing.T) {
	cards := writeCards(t, map[string]string{"pyyaml/GHSA-a.cards": card("GHSA-a", "pkg:pypi/pyyaml", `[{introduced: "0", fixed: "5.4"}]`)})
	got := SkippedVerdicts([]Skipped{{Purl: "pkg:pypi/pyyaml", Version: ">=5", Reason: SkipUnpinned}, {Purl: "pkg:pypi/six", Reason: SkipUnpinned}}, cards)
	if len(got) != 1 || got[0].Verdict != engine.Unknown || got[0].Reason != SkipUnpinned || got[0].Advisory != "GHSA-a" {
		t.Errorf("verdicts = %+v", got)
	}
}

// The go toolchain declares the standard library at "go1.x"; it is pinned at "1.x", the version
// advisories name.
func TestClosureOfGoStdlib(t *testing.T) {
	got := ClosureOf(sbom.Inventory{Components: []sbom.Component{comp("pkg:golang/stdlib", "go1.25.0", "transitive")}})
	if len(got.Skipped) != 0 || len(got.Dependencies) != 1 || got.Dependencies[0].Version != "1.25.0" {
		t.Errorf("closure = %+v", got)
	}
}
