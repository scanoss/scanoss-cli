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
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/scanoss/reach/appreach"
	engine "github.com/scanoss/reach/vulnreach"

	"github.com/scanoss/scanoss.go/pkg/sbom"
	"github.com/scanoss/scanoss.go/pkg/sbom/depsource"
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
// is covered by the pin; a second version of a package is skipped, the declared one kept, except
// a Go module's lower version, which minimal version selection does not build.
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

// A Go module is analyzed at the version minimal version selection builds, the highest one its
// graph holds, ordered as semver (v2.2.10 is above v2.2.8). The lower ones are not built, so they
// are no conflict; a second module of the repository that selects another version is one.
// Before D9 the lowest version string was analyzed and the built one reported version_conflict.
func TestClosureOfGoTakesTheBuiltVersion(t *testing.T) {
	gomod := func(manifest, version string) sbom.Component {
		return sbom.Component{Purl: "pkg:golang/gopkg.in/yaml.v2", Version: version, Scope: sbom.ScopeDeclared,
			Evidence: []sbom.FileEvidence{{Path: manifest, MatchType: "declared"}}}
	}
	inv := sbom.Inventory{
		Components: []sbom.Component{
			gomod("go.mod", "v2.0.0-20170812160011-eb3733d160e7"),
			gomod("go.mod", "v2.2.1"),
			gomod("go.mod", "v2.2.8"),
			gomod("go.mod", "v2.2.10"),
			gomod("tools/go.mod", "v2.2.1"),
		},
		Dependencies: []sbom.DependencyRoot{
			{Manifest: "go.mod", Lockfile: "go.mod", Ecosystem: "golang", Status: sbom.GraphComplete},
			{Manifest: "tools/go.mod", Lockfile: "tools/go.mod", Ecosystem: "golang", Status: sbom.GraphComplete},
		},
	}
	got := ClosureOf(inv)
	want := []appreach.Dependency{{Purl: "pkg:golang/gopkg.in/yaml.v2", Version: "v2.2.10", Direct: true}}
	if !reflect.DeepEqual(got.Dependencies, want) {
		t.Errorf("dependencies = %+v\nwant %+v", got.Dependencies, want)
	}
	wantSkipped := []Skipped{{Purl: "pkg:golang/gopkg.in/yaml.v2", Version: "v2.2.1", Reason: SkipVersionConflict, Manifest: "tools/go.mod"}}
	if !reflect.DeepEqual(got.Skipped, wantSkipped) {
		t.Errorf("skipped = %+v\nwant %+v", got.Skipped, wantSkipped)
	}
}

// The pygoat repro: the project installs its root requirements.txt, and lab manifests in
// subfolders pin other versions for their own containers. The root's versions are analyzed and
// the labs' are conflicts naming their manifest, never merged in. Before D9 the lowest version
// string won: Django 3.2.18 from a lab, and Pillow "12.1.0" over "8.0.0" only as strings.
func TestClosureOfPythonTakesTheProjectManifest(t *testing.T) {
	got := fixtureClosure(t, "testdata/closure/pygoat")
	if want := []string{"pkg:pypi/django@4.2", "pkg:pypi/flask@2.0.3", "pkg:pypi/pillow@12.1.0"}; !reflect.DeepEqual(depRefs(got), want) {
		t.Errorf("dependencies = %v, want %v", depRefs(got), want)
	}
	wantSkipped := []Skipped{
		{Purl: "pkg:pypi/django", Version: "3.2.18", Reason: SkipVersionConflict, Manifest: "dockerized_labs/sensitive_data_exposure/requirements.txt"},
		{Purl: "pkg:pypi/pillow", Version: "8.0.0", Reason: SkipVersionConflict, Manifest: "dockerized_labs/a9_uckv_lab/requirements.txt"},
	}
	if !reflect.DeepEqual(got.Skipped, wantSkipped) {
		t.Errorf("skipped = %+v\nwant %+v", got.Skipped, wantSkipped)
	}
}

// npm installs qs three times. The hoisted copy, the one the project's own require('qs') and
// every package without a nested copy load, is analyzed; it is neither the lowest nor the highest
// version. Before D9 the lowest version string (express's nested 2.2.4) was.
func TestClosureOfNpmTakesTheHoistedCopy(t *testing.T) {
	got := fixtureClosure(t, "testdata/closure/npm-nested")
	if !slices.Contains(depRefs(got), "pkg:npm/qs@2.4.2") {
		t.Errorf("dependencies = %v, want qs@2.4.2", depRefs(got))
	}
	wantSkipped := []Skipped{
		{Purl: "pkg:npm/qs", Version: "2.2.4", Reason: SkipVersionConflict, Manifest: "package.json"},
		{Purl: "pkg:npm/qs", Version: "6.5.2", Reason: SkipVersionConflict, Manifest: "package.json"},
	}
	if !reflect.DeepEqual(got.Skipped, wantSkipped) {
		t.Errorf("skipped = %+v\nwant %+v", got.Skipped, wantSkipped)
	}
}

func fixtureClosure(t *testing.T, root string) Closure {
	t.Helper()
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	inv, failed := depsource.Inventory(context.Background(), root, depsource.Select(files), depsource.Options{})
	if len(failed) != 0 {
		t.Fatalf("failed: %v", failed)
	}
	return ClosureOf(inv)
}

func depRefs(c Closure) []string {
	var out []string
	for _, d := range c.Dependencies {
		out = append(out, d.Purl+"@"+d.Version)
	}
	return out
}

// A version left out by a conflict is pinned, so only the cards whose ranges hold it make an
// unknown row; before D9 every card of the package did (pygoat: all 127 Django advisories on 4.2).
func TestSkippedVerdictsConflictInRangeOnly(t *testing.T) {
	cards := writeCards(t, map[string]string{
		"django/GHSA-old.cards": card("GHSA-old", "pkg:pypi/django", `[{introduced: "0.91", fixed: "0.91.2"}]`),
		"django/GHSA-new.cards": card("GHSA-new", "pkg:pypi/django", `[{introduced: "3.0", fixed: "3.2.19"}]`),
	})
	got := SkippedVerdicts([]Skipped{{Purl: "pkg:pypi/django", Version: "3.2.18", Reason: SkipVersionConflict}}, cards)
	if len(got) != 1 || got[0].Advisory != "GHSA-new" || got[0].Verdict != engine.Unknown || got[0].Reason != SkipVersionConflict {
		t.Errorf("verdicts = %+v", got)
	}
}

// Depth decides before the lockfile: an example's poetry.lock in a subfolder does not outrank the
// project's own requirements.txt at the root.
func TestClosureOfRootManifestBeatsADeeperLockfile(t *testing.T) {
	pin := func(manifest, version string) sbom.Component {
		return sbom.Component{Purl: "pkg:pypi/django", Version: version, Scope: sbom.ScopeDeclared,
			Evidence: []sbom.FileEvidence{{Path: manifest, MatchType: "declared"}}}
	}
	inv := sbom.Inventory{
		Components: []sbom.Component{pin("requirements.txt", "4.2"), pin("examples/demo/pyproject.toml", "3.2.18")},
		Dependencies: []sbom.DependencyRoot{
			{Manifest: "examples/demo/pyproject.toml", Lockfile: "examples/demo/poetry.lock", Ecosystem: "pypi", Status: sbom.GraphComplete},
		},
	}
	got := ClosureOf(inv)
	if want := []string{"pkg:pypi/django@4.2"}; !reflect.DeepEqual(depRefs(got), want) {
		t.Errorf("dependencies = %v, want %v", depRefs(got), want)
	}
	wantSkipped := []Skipped{{Purl: "pkg:pypi/django", Version: "3.2.18", Reason: SkipVersionConflict, Manifest: "examples/demo/pyproject.toml"}}
	if !reflect.DeepEqual(got.Skipped, wantSkipped) {
		t.Errorf("skipped = %+v\nwant %+v", got.Skipped, wantSkipped)
	}
}

func TestNPMCopiesNeedUnambiguousLock(t *testing.T) {
	const caller = "pkg:npm/%40scope/caller"
	const target = "pkg:npm/target"
	inv := sbom.Inventory{Components: []sbom.Component{
		comp(caller, "1.0.0", "declared"),
		comp(target, "1.0.0", "declared"),
		comp(target, "2.0.0", "transitive"),
	}}
	root := sbom.DependencyRoot{Manifest: "manifest", Ecosystem: "npm", Lockfile: "package-lock.json", Status: sbom.GraphComplete,
		Edges: []sbom.DependencyEdge{{From: caller + "@1.0.0", To: target + "@2.0.0"}}}
	inv.Dependencies = []sbom.DependencyRoot{root}
	c, _ := WithInstances(ClosureOf(inv), nil)
	if c.npmCopies[npmHop{caller + "@1.0.0", target + "@1.0.0"}] != "2.0.0" {
		t.Fatalf("missing scoped caller binding: %v", c.npmCopies)
	}
	incomplete, ambiguous, missing := root, root, root
	incomplete.Status = sbom.GraphUnknown
	missing.Lockfile = ""
	ambiguous.Edges = append(ambiguous.Edges, sbom.DependencyEdge{From: caller + "@1.0.0", To: target + "@1.0.0"}, root.Edges[0])
	for name, roots := range map[string][]sbom.DependencyRoot{
		"incomplete": {incomplete}, "two roots": {root, root}, "ambiguous": {ambiguous}, "no lock": {missing},
	} {
		inv.Dependencies = roots
		if got := ClosureOf(inv).npmCopies; len(got) != 0 {
			t.Errorf("%s: unexpected conflicts %v", name, got)
		}
	}
}

func TestCardLanguages(t *testing.T) {
	var c Closure
	if got := c.CardLanguages(); got != nil {
		t.Fatalf("empty inventory: %v", got)
	}
	for _, p := range []string{"npm/a", "npm/b", "golang/x", "pypi/foo", "maven/org/lib", "cargo/a", "gem/x", "github/org/copy", "github/org/other"} {
		c.Dependencies = append(c.Dependencies, appreach.Dependency{Purl: "pkg:" + p})
	}
	c.Skipped = []Skipped{{Purl: "pkg:nuget/Unpinned"}}
	want := []string{"javascript", "go", "python", "java", "rust", "ruby", "c", "cpp", "csharp"}
	if got := c.CardLanguages(); !slices.Equal(got, want) {
		t.Fatalf("languages: %v, want %v", got, want)
	}
	c.Skipped = append(c.Skipped, Skipped{Purl: "pkg:future/new"})
	if got := c.CardLanguages(); got != nil {
		t.Fatalf("unknown skipped ecosystem: %v", got)
	}
	c.Skipped = nil
	c.Dependencies = append(c.Dependencies, appreach.Dependency{Purl: "pkg:future/new"})
	if got := c.CardLanguages(); got != nil {
		t.Fatalf("unknown ecosystem: %v", got)
	}
}
