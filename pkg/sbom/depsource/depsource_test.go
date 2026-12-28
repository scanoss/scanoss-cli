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

package depsource

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	spdxjson "github.com/spdx/tools-golang/json"
	"github.com/spdx/tools-golang/spdx/v2/v2_3"
	"github.com/spdx/tools-golang/spdxlib"

	"github.com/scanoss/scanoss.go/pkg/dependencies/parsers"
	"github.com/scanoss/scanoss.go/pkg/dependencies/resolve"
	"github.com/scanoss/scanoss.go/pkg/dependencies/resolve/toolchain"
	"github.com/scanoss/scanoss.go/pkg/sbom"
)

func npm(name string) resolve.Node {
	return resolve.Node{ID: resolve.NodeID("pkg:npm/" + name + "@1.0.0"), PURL: "pkg:npm/" + name, Version: "1.0.0"}
}

func id(name string) resolve.NodeID { return npm(name).ID }

func edge(from, to string) resolve.Edge { return resolve.Edge{From: id(from), To: id(to)} }

// sampleGraph covers every shape the projection has to get right: a diamond (a -> b, a -> c,
// b -> d, c -> d), a cycle (cyc1 <-> cyc2), a dev-only subtree (jest -> jest-core), a package
// both dev- and runtime-reachable (shared, through jest and through left), a local node with a
// child (tool -> toolchild), a partial root and an unknown root.
func sampleGraph() resolve.Graph {
	tool := resolve.Node{ID: "pkg:npm/tool", PURL: "pkg:npm/tool", Local: true}
	nodes := []resolve.Node{npm("a"), npm("b"), npm("c"), npm("cyc1"), npm("cyc2"), npm("d"),
		npm("jest"), npm("jest-core"), npm("left"), npm("p1"), npm("p2"), npm("shared"), tool, npm("toolchild")}
	main := resolve.Root{
		Manifest: "package.json", Lockfile: "package-lock.json", Ecosystem: resolve.EcosystemNPM,
		Status: resolve.StatusComplete, DevKnown: true,
		Members: []resolve.Member{
			{ID: id("a"), Direct: true}, {ID: id("b")}, {ID: id("c")},
			{ID: id("cyc1"), Direct: true}, {ID: id("cyc2")}, {ID: id("d")},
			{ID: id("jest"), Direct: true, Dev: true}, {ID: id("jest-core"), Dev: true},
			{ID: id("left"), Direct: true}, {ID: id("shared")},
			{ID: tool.ID, Direct: true}, {ID: id("toolchild")},
		},
		Edges: []resolve.Edge{
			edge("a", "b"), edge("a", "c"), edge("b", "d"), edge("c", "d"),
			edge("cyc1", "cyc2"), edge("cyc2", "cyc1"),
			edge("jest", "jest-core"), edge("jest", "shared"), edge("left", "shared"),
			{From: tool.ID, To: id("toolchild")},
		},
	}
	partial := resolve.Root{
		Manifest: "web/package.json", Lockfile: "web/yarn.lock", Ecosystem: resolve.EcosystemNPM,
		Status: resolve.StatusPartial, Reason: resolve.ReasonManifestMissing, Detail: "no package.json",
		Members: []resolve.Member{{ID: id("p1")}, {ID: id("p2")}},
		Edges:   []resolve.Edge{edge("p1", "p2")},
	}
	unknown := resolve.Root{
		Manifest: "broken/package.json", Lockfile: "broken/package-lock.json", Ecosystem: resolve.EcosystemNPM,
		Status: resolve.StatusUnknown, Reason: resolve.ReasonMalformed, Detail: "unexpected end of JSON input",
	}
	return resolve.Graph{Nodes: nodes, Roots: []resolve.Root{unknown, main, partial}}
}

func refs(comps []sbom.Component) []string {
	out := make([]string, 0, len(comps))
	for _, c := range comps {
		out = append(out, c.Ref())
	}
	slices.Sort(out)
	return out
}

func find(t *testing.T, inv sbom.Inventory, ref string) sbom.Component {
	t.Helper()
	for _, c := range inv.Components {
		if c.Ref() == ref {
			return c
		}
	}
	t.Fatalf("component %s missing from %v", ref, refs(inv.Components))
	return sbom.Component{}
}

func TestGraphKeepsRuntimeMembersAndDropsDev(t *testing.T) {
	inv := Graph(sampleGraph())

	want := []string{
		"pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0", "pkg:npm/c@1.0.0", "pkg:npm/cyc1@1.0.0", "pkg:npm/cyc2@1.0.0",
		"pkg:npm/d@1.0.0", "pkg:npm/left@1.0.0", "pkg:npm/p1@1.0.0", "pkg:npm/p2@1.0.0", "pkg:npm/shared@1.0.0",
		"pkg:npm/tool", "pkg:npm/toolchild@1.0.0",
	}
	if got := refs(inv.Components); !slices.Equal(got, want) {
		t.Errorf("components:\n got %q\nwant %q", got, want)
	}
	for _, c := range inv.Components {
		if !c.IsDeclared() {
			t.Errorf("%s should be declared, got %q", c.Ref(), c.Scope)
		}
	}

	a := find(t, inv, "pkg:npm/a@1.0.0")
	if want := []sbom.FileEvidence{{Path: "package.json", MatchType: "declared"}}; !reflect.DeepEqual(a.Evidence, want) {
		t.Errorf("direct member evidence = %+v", a.Evidence)
	}
	d := find(t, inv, "pkg:npm/d@1.0.0")
	if want := []sbom.FileEvidence{{Path: "package.json", MatchType: "transitive"}}; !reflect.DeepEqual(d.Evidence, want) {
		t.Errorf("transitive member evidence = %+v", d.Evidence)
	}
	if tool := find(t, inv, "pkg:npm/tool"); !tool.Local {
		t.Error("the workspace package must be marked local")
	}
	if left := find(t, inv, "pkg:npm/left@1.0.0"); left.Local {
		t.Error("a registry package must not be marked local")
	}
}

func TestGraphRootsAndEdges(t *testing.T) {
	inv := Graph(sampleGraph())

	if len(inv.Dependencies) != 3 {
		t.Fatalf("want 3 roots, got %+v", inv.Dependencies)
	}
	unknown, main, partial := inv.Dependencies[0], inv.Dependencies[1], inv.Dependencies[2]

	if unknown.Status != sbom.GraphUnknown || unknown.Reason != "malformed" || unknown.Detail == "" || len(unknown.Edges) != 0 {
		t.Errorf("unknown root = %+v", unknown)
	}
	if partial.Status != sbom.GraphPartial || partial.Reason != "manifest_missing" || partial.Lockfile != "web/yarn.lock" {
		t.Errorf("partial root = %+v", partial)
	}
	if !slices.Equal(partial.Edges, []sbom.DependencyEdge{{From: "pkg:npm/p1@1.0.0", To: "pkg:npm/p2@1.0.0"}}) {
		t.Errorf("partial edges = %+v", partial.Edges)
	}
	if main.Status != sbom.GraphComplete || main.Ecosystem != "npm" || !main.DevKnown || main.Reason != "" {
		t.Errorf("complete root = %+v", main)
	}
	wantEdges := []sbom.DependencyEdge{
		{From: "pkg:npm/a@1.0.0", To: "pkg:npm/b@1.0.0"},
		{From: "pkg:npm/a@1.0.0", To: "pkg:npm/c@1.0.0"},
		{From: "pkg:npm/b@1.0.0", To: "pkg:npm/d@1.0.0"},
		{From: "pkg:npm/c@1.0.0", To: "pkg:npm/d@1.0.0"},
		{From: "pkg:npm/cyc1@1.0.0", To: "pkg:npm/cyc2@1.0.0"},
		{From: "pkg:npm/cyc2@1.0.0", To: "pkg:npm/cyc1@1.0.0"},
		{From: "pkg:npm/left@1.0.0", To: "pkg:npm/shared@1.0.0"},
		{From: "pkg:npm/tool", To: "pkg:npm/toolchild@1.0.0"},
	}
	if !slices.Equal(main.Edges, wantEdges) {
		t.Errorf("complete root edges:\n got %+v\nwant %+v", main.Edges, wantEdges)
	}
}

// A node that two roots reach is one component with one evidence per root, so a root's
// membership is still readable after the merge.
func TestGraphMergesSharedNodes(t *testing.T) {
	g := resolve.Graph{
		Nodes: []resolve.Node{npm("x")},
		Roots: []resolve.Root{
			{Manifest: "a/package.json", Lockfile: "package-lock.json", Status: resolve.StatusComplete, Members: []resolve.Member{{ID: id("x"), Direct: true}}},
			{Manifest: "b/package.json", Lockfile: "package-lock.json", Status: resolve.StatusComplete, Members: []resolve.Member{{ID: id("x")}}},
		},
	}
	inv := Graph(g)
	if len(inv.Components) != 1 {
		t.Fatalf("want 1 component, got %+v", inv.Components)
	}
	want := []sbom.FileEvidence{{Path: "a/package.json", MatchType: "declared"}, {Path: "b/package.json", MatchType: "transitive"}}
	if got := inv.Components[0].Evidence; !reflect.DeepEqual(got, want) {
		t.Errorf("evidence = %+v, want %+v", got, want)
	}
}

func copyFixture(t *testing.T, dst, fixture string) {
	t.Helper()
	src := filepath.Join("..", "..", "dependencies", "resolve", "lockfile", "testdata", fixture)
	if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const pomXML = `<project><dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.12.0</version></dependency></dependencies></project>`

// TestInventory reads a tree where a lockfile covers its manifest (no flat range entry for it),
// a Cargo workspace yields one root per member, a pom.xml has no lockfile (flat), and a malformed
// lockfile leaves its package.json to the flat parser.
func TestInventory(t *testing.T) {
	root := t.TempDir()
	copyFixture(t, root, "package-lock/dev-scope")
	writeFile(t, filepath.Join(root, "package.json"), `{"dependencies":{"left":"^1.0.0"},"devDependencies":{"jest":"^29.0.0"}}`)
	copyFixture(t, filepath.Join(root, "rust"), "cargo/workspace")
	writeFile(t, filepath.Join(root, "java", "pom.xml"), pomXML)
	copyFixture(t, filepath.Join(root, "broken"), "package-lock/malformed")
	writeFile(t, filepath.Join(root, "broken", "package.json"), `{"dependencies":{"express":"^4.0.0"}}`)

	var files []string
	if err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	selected := Select(files)
	wantSelected := []string{"broken/package-lock.json", "broken/package.json", "java/pom.xml", "package-lock.json", "package.json", "rust/Cargo.lock"}
	var gotSelected []string
	for _, f := range selected {
		gotSelected = append(gotSelected, relSlash(root, f))
	}
	slices.Sort(gotSelected)
	if !slices.Equal(gotSelected, wantSelected) {
		t.Errorf("Select = %q, want %q", gotSelected, wantSelected)
	}

	inv, failed := Inventory(t.Context(), root, selected, Options{})
	// The malformed lockfile is reported on its root, not as a failure, and its root covers
	// both files, so the flat parser never reads them.
	if failed != nil {
		t.Errorf("failed = %v, want nil", failed)
	}

	var roots []string
	for _, r := range inv.Dependencies {
		roots = append(roots, fmt.Sprintf("%s %s", r.Manifest, r.Status))
	}
	wantRoots := []string{
		"broken/package.json unknown",
		"package.json complete",
		"packages/tool/package.json complete",
		"rust/Cargo.toml complete",
		"rust/crates/app/Cargo.toml complete",
		"rust/crates/lib/Cargo.toml complete",
	}
	if !slices.Equal(roots, wantRoots) {
		t.Errorf("roots:\n got %q\nwant %q", roots, wantRoots)
	}

	got := refs(inv.Components)
	for _, absent := range []string{
		"pkg:npm/left@^1.0.0", "pkg:npm/jest@^29.0.0", // covered by a resolved root
		"pkg:npm/express@^4.0.0", // covered by the unknown root: an unreadable lockfile lists no members
	} {
		if slices.Contains(got, absent) {
			t.Errorf("%s must not appear: a manifest its lockfile covers is not parsed flat (got %q)", absent, got)
		}
	}
	for _, present := range []string{
		"pkg:npm/left@1.0.0", "pkg:npm/shared@1.0.0", // runtime, from the graph
		"pkg:npm/jest@29.0.0",                            // dev in the main root, runtime in the workspace member
		"pkg:cargo/serde@1.0.200", "pkg:cargo/lib@0.1.0", // Cargo, including the local crate
		"pkg:maven/org.apache.commons/commons-lang3@3.12.0", // flat fallback, no lockfile
	} {
		if !slices.Contains(got, present) {
			t.Errorf("%s missing from %q", present, got)
		}
	}
	// jest is dev for the main root and runtime for the workspace member, so it is kept with
	// the member's evidence only; the same goes for what it pulls in.
	jest := find(t, inv, "pkg:npm/jest@29.0.0")
	if want := []sbom.FileEvidence{{Path: "packages/tool/package.json", MatchType: "declared"}}; !reflect.DeepEqual(jest.Evidence, want) {
		t.Errorf("jest evidence = %+v, want only the workspace member that needs it at runtime", jest.Evidence)
	}
	core := find(t, inv, "pkg:npm/jest-core@29.0.0")
	if want := []sbom.FileEvidence{{Path: "packages/tool/package.json", MatchType: "transitive"}}; !reflect.DeepEqual(core.Evidence, want) {
		t.Errorf("jest-core evidence = %+v", core.Evidence)
	}
}

// Declared components come from the parsed manifests without a service call: each PURL is split
// into base + version, scoped npm PURLs split correctly, and only exact duplicates (same PURL +
// version) are collapsed. A declared range (package.json "^1.3.0") is kept alongside its
// resolved pin (package-lock.json "1.3.0"): those are not duplicates.
func TestManifests(t *testing.T) {
	declared := &parsers.LocalDependencies{
		Files: []parsers.LocalDependency{
			{File: "package.json", Purls: []parsers.LocalPurl{
				{Purl: "pkg:npm/left-pad", Requirement: "^1.3.0"},
				{Purl: "pkg:npm/dup@1.0.0", Requirement: "1.0.0"},
			}},
			{File: "package-lock.json", Purls: []parsers.LocalPurl{
				{Purl: "pkg:npm/left-pad@1.3.0", Requirement: "1.3.0"},
				{Purl: "pkg:npm/@scope/pkg@2.1.0", Requirement: "2.1.0"},
				{Purl: "pkg:npm/dup@1.0.0", Requirement: "1.0.0"},
				{Purl: "pkg:npm/multi@1.0.0", Requirement: "1.0.0"},
				{Purl: "pkg:npm/multi@2.0.0", Requirement: "2.0.0"},
			}},
		},
	}

	got := Manifests(declared, "")
	byKey := make(map[string]sbom.Component, len(got.Components))
	for _, c := range got.Components {
		if _, dup := byKey[c.Ref()]; dup {
			t.Errorf("duplicate entry for %s", c.Ref())
		}
		byKey[c.Ref()] = c
		if !c.IsDeclared() {
			t.Errorf("%s should have declared scope", c.Purl)
		}
	}
	for _, w := range []string{
		"pkg:npm/left-pad@^1.3.0",
		"pkg:npm/left-pad@1.3.0",
		"pkg:npm/@scope/pkg@2.1.0",
		"pkg:npm/multi@1.0.0",
		"pkg:npm/multi@2.0.0",
		"pkg:npm/dup@1.0.0",
	} {
		c, ok := byKey[w]
		if !ok {
			t.Errorf("missing %q in %v", w, byKey)
			continue
		}
		if len(c.Evidence) == 0 || c.Evidence[0].MatchType != "declared" {
			t.Errorf("%s should carry declared evidence, got %+v", w, c.Evidence)
		}
	}
	if dup := byKey["pkg:npm/dup@1.0.0"]; len(dup.Evidence) != 2 {
		t.Errorf("dup@1.0.0 should keep both manifest occurrences, got %+v", dup.Evidence)
	}
}

func TestMerge(t *testing.T) {
	shared := resolve.Node{ID: "pkg:npm/a@1.0.0", PURL: "pkg:npm/a", Version: "1.0.0"}
	only := resolve.Node{ID: "pkg:npm/b@1.0.0", PURL: "pkg:npm/b", Version: "1.0.0"}
	g := merge([]resolve.Graph{
		{Nodes: []resolve.Node{shared, only}, Roots: []resolve.Root{{Manifest: "z/package.json", Lockfile: "z/package-lock.json"}}},
		{Nodes: []resolve.Node{shared}, Roots: []resolve.Root{{Manifest: "a/package.json", Lockfile: "a/yarn.lock"}}},
	})

	if !slices.Equal(g.Nodes, []resolve.Node{shared, only}) {
		t.Errorf("nodes: %v", g.Nodes)
	}
	var manifests []string
	for _, r := range g.Roots {
		manifests = append(manifests, r.Manifest)
	}
	if !slices.Equal(manifests, []string{"a/package.json", "z/package.json"}) {
		t.Errorf("roots: %v", manifests)
	}
}

// The graph rendered as CycloneDX, exactly: the diamond's shared leaf is listed once per
// dependant, the cycle keeps both edges, the dev subtree and every edge into it are gone, the
// package both dev- and runtime-reachable keeps only its runtime edge, the local node keeps its
// child, and the three roots state their completeness.
func TestGraphRendersCycloneDX(t *testing.T) {
	out, err := sbom.Generate(Graph(sampleGraph()), sbom.FormatCycloneDX, sbom.WithProjectName("proj"))
	if err != nil {
		t.Fatal(err)
	}
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(strings.NewReader(out), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatal(err)
	}

	got := map[string][]string{}
	for _, d := range *bom.Dependencies {
		targets := []string{}
		if d.Dependencies != nil {
			targets = append(targets, *d.Dependencies...)
		}
		got[d.Ref] = targets
	}
	want := map[string][]string{
		"proj": {"broken/package.json@broken/package-lock.json", "package.json@package-lock.json", "web/package.json@web/yarn.lock"},
		"broken/package.json@broken/package-lock.json": {},
		"package.json@package-lock.json":               {"pkg:npm/a@1.0.0", "pkg:npm/cyc1@1.0.0", "pkg:npm/left@1.0.0", "pkg:npm/tool"},
		"web/package.json@web/yarn.lock":               {},
		"pkg:npm/a@1.0.0":                              {"pkg:npm/b@1.0.0", "pkg:npm/c@1.0.0"},
		"pkg:npm/b@1.0.0":                              {"pkg:npm/d@1.0.0"},
		"pkg:npm/c@1.0.0":                              {"pkg:npm/d@1.0.0"},
		"pkg:npm/d@1.0.0":                              {},
		"pkg:npm/cyc1@1.0.0":                           {"pkg:npm/cyc2@1.0.0"},
		"pkg:npm/cyc2@1.0.0":                           {"pkg:npm/cyc1@1.0.0"},
		"pkg:npm/left@1.0.0":                           {"pkg:npm/shared@1.0.0"},
		"pkg:npm/shared@1.0.0":                         {},
		"pkg:npm/tool":                                 {"pkg:npm/toolchild@1.0.0"},
		"pkg:npm/toolchild@1.0.0":                      {},
		"pkg:npm/p1@1.0.0":                             {"pkg:npm/p2@1.0.0"},
		"pkg:npm/p2@1.0.0":                             {},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("dependencies:\n got %v\nwant %v", got, want)
	}
	if strings.Contains(out, "jest") {
		t.Error("dev packages must not appear anywhere in the document")
	}

	if bom.Compositions == nil {
		t.Fatal("want one composition per root")
	}
	var compositions []string
	for _, c := range *bom.Compositions {
		compositions = append(compositions, string(c.Aggregate)+" "+string((*c.Dependencies)[0]))
	}
	wantCompositions := []string{
		"unknown broken/package.json@broken/package-lock.json",
		"complete package.json@package-lock.json",
		"incomplete web/package.json@web/yarn.lock",
	}
	if !slices.Equal(compositions, wantCompositions) {
		t.Errorf("compositions = %q, want %q", compositions, wantCompositions)
	}
}

func TestGraphRendersSPDX(t *testing.T) {
	out, err := sbom.Generate(Graph(sampleGraph()), sbom.FormatSPDX, sbom.WithProjectName("proj"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := spdxjson.Read(strings.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if err := spdxlib.ValidateDocument(doc); err != nil {
		t.Errorf("spdxlib.ValidateDocument: %v", err)
	}
	names := map[string]string{"DOCUMENT": "DOCUMENT"}
	for _, p := range doc.Packages {
		names[string(p.PackageSPDXIdentifier)] = p.PackageName
	}
	var depends []string
	for _, r := range doc.Relationships {
		if r.Relationship == "DEPENDS_ON" {
			depends = append(depends, names[string(r.RefA.ElementRefID)]+" -> "+names[string(r.RefB.ElementRefID)])
		}
	}
	want := []string{
		"proj -> broken/package.json",
		"proj -> package.json",
		"package.json -> a", "package.json -> cyc1", "package.json -> left", "package.json -> tool",
		"proj -> web/package.json",
		"a -> b", "a -> c",
		"b -> d",
		"c -> d",
		"cyc1 -> cyc2",
		"cyc2 -> cyc1",
		"left -> shared",
		"tool -> toolchild",
		"p1 -> p2",
	}
	if !slices.Equal(depends, want) {
		t.Errorf("DEPENDS_ON:\n got %q\nwant %q", depends, want)
	}
	if strings.Contains(out, "jest") {
		t.Error("dev packages must not appear anywhere in the document")
	}
}

// One package.json resolved by both package-lock.json and yarn.lock is two roots, and each must
// depend on the version its own lockfile resolved: evidence names only the manifest, so keying
// direct members by it made both roots depend on both versions.
func TestTwoLockfilesForOneManifest(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "package.json"), `{"name":"app","dependencies":{"left":"^1.0.0"}}`)
	writeFile(t, filepath.Join(root, "package-lock.json"), `{"name":"app","lockfileVersion":3,"packages":{
"":{"name":"app","dependencies":{"left":"^1.0.0"}},
"node_modules/left":{"version":"1.0.1"}}}`)
	writeFile(t, filepath.Join(root, "yarn.lock"), "left@^1.0.0:\n  version \"1.0.2\"\n")
	files := []string{filepath.Join(root, "package.json"), filepath.Join(root, "package-lock.json"), filepath.Join(root, "yarn.lock")}
	inv, failed := Inventory(t.Context(), root, Select(files), Options{})
	if failed != nil {
		t.Fatalf("failed = %v", failed)
	}
	want := map[string][]string{
		"package.json@package-lock.json": {"pkg:npm/left@1.0.1"},
		"package.json@yarn.lock":         {"pkg:npm/left@1.0.2"},
	}

	out, err := sbom.Generate(inv, sbom.FormatCycloneDX, sbom.WithProjectName("proj"))
	if err != nil {
		t.Fatal(err)
	}
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(strings.NewReader(out), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatal(err)
	}
	for _, d := range *bom.Dependencies {
		wantTargets, isRoot := want[d.Ref]
		if !isRoot {
			continue
		}
		var got []string
		if d.Dependencies != nil {
			got = *d.Dependencies
		}
		if !slices.Equal(got, wantTargets) {
			t.Errorf("CycloneDX %s dependsOn %q, want %q", d.Ref, got, wantTargets)
		}
		delete(want, d.Ref)
	}
	if len(want) != 0 {
		t.Errorf("CycloneDX has no dependencies entry for %v", want)
	}

	out, err = sbom.Generate(inv, sbom.FormatSPDX, sbom.WithProjectName("proj"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := spdxjson.Read(strings.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	pkgs := map[string]*v2_3.Package{}
	for _, p := range doc.Packages {
		pkgs[string(p.PackageSPDXIdentifier)] = p
	}
	versions := map[string][]string{}
	for _, r := range doc.Relationships {
		from, to := pkgs[string(r.RefA.ElementRefID)], pkgs[string(r.RefB.ElementRefID)]
		if r.Relationship != "DEPENDS_ON" || from == nil || to == nil || from.PackageName != "package.json" {
			continue
		}
		versions[string(r.RefA.ElementRefID)] = append(versions[string(r.RefA.ElementRefID)], to.PackageName+"@"+to.PackageVersion)
	}
	var got []string
	for _, v := range versions {
		got = append(got, strings.Join(v, ","))
	}
	slices.Sort(got)
	if wantSPDX := []string{"left@1.0.1", "left@1.0.2"}; !slices.Equal(got, wantSPDX) {
		t.Errorf("SPDX DEPENDS_ON per root package.json = %q, want one root on each version %q", got, wantSPDX)
	}
}

// A module whose requirements are all local replace directives resolves without the network.
func goChainProject(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS(filepath.Join("testdata", "gomod-chain"))); err != nil {
		t.Fatal(err)
	}
	return root
}

func goModRoot(t *testing.T, inv sbom.Inventory) sbom.DependencyRoot {
	t.Helper()
	for _, r := range inv.Dependencies {
		if r.Manifest == "go.mod" {
			return r
		}
	}
	t.Fatalf("no go.mod root in %+v", inv.Dependencies)
	return sbom.DependencyRoot{}
}

func goToolchainOptions() Options {
	return Options{
		Toolchain:        map[string]bool{"go.mod": true},
		ToolchainOptions: toolchain.Options{Env: []string{"GOPROXY=off", "GOFLAGS=-mod=readonly"}},
	}
}

func TestInventoryToolchainResolvesTransitiveGoEdges(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}
	root := goChainProject(t)
	inv, failed := Inventory(t.Context(), root, []string{filepath.Join(root, "go.mod")}, goToolchainOptions())
	if failed != nil {
		t.Fatalf("failed = %v", failed)
	}
	r := goModRoot(t, inv)
	if r.Status != sbom.GraphStatus(resolve.StatusComplete) {
		t.Fatalf("status = %s (%s): %s", r.Status, r.Reason, r.Detail)
	}
	direct := map[string]bool{}
	for _, d := range r.Direct {
		direct[d] = true
	}
	transitive := false
	for _, e := range r.Edges {
		if !direct[e.From] && e.From != "" {
			transitive = true
		}
	}
	if !transitive {
		t.Errorf("no edge starts outside the direct set %v: %v", r.Direct, r.Edges)
	}
}

func TestInventoryToolchainFallsBackToLockfileWhenToolIsMissing(t *testing.T) {
	root := goChainProject(t)
	t.Setenv("PATH", "")
	inv, failed := Inventory(t.Context(), root, []string{filepath.Join(root, "go.mod")}, goToolchainOptions())
	if failed != nil {
		t.Fatalf("failed = %v", failed)
	}
	r := goModRoot(t, inv)
	if r.Status != sbom.GraphStatus(resolve.StatusPartial) || r.Reason != string(resolve.ReasonEdgesUnknown) {
		t.Errorf("root is %s (%s), want the lockfile result partial (edges_unknown)", r.Status, r.Reason)
	}
}

func TestInventoryWithoutToolchainOptionReadsLockfileOnly(t *testing.T) {
	root := goChainProject(t)
	inv, _ := Inventory(t.Context(), root, []string{filepath.Join(root, "go.mod")}, Options{})
	if r := goModRoot(t, inv); r.Reason != string(resolve.ReasonEdgesUnknown) {
		t.Errorf("reason = %s, want edges_unknown", r.Reason)
	}
}

// TestManifestsDropPurlQualifiers: a PURL with qualifiers, such as a Conan reference with a user
// and a channel, is a component of its package and version. The qualifiers are not part of the
// version.
func TestManifestsDropPurlQualifiers(t *testing.T) {
	declared := &parsers.LocalDependencies{
		Files: []parsers.LocalDependency{
			{File: "conanfile.txt", Purls: []parsers.LocalPurl{
				{Purl: "pkg:conan/mylib@2.4.0?channel=stable&user=acme", Requirement: "2.4.0"},
				{Purl: "pkg:conan/poco?channel=stable&user=acme", Requirement: ">=1.0 <2"},
			}},
		},
	}
	got := Manifests(declared, "")
	var refs []string
	for _, c := range got.Components {
		refs = append(refs, c.Ref())
	}
	slices.Sort(refs)
	want := []string{"pkg:conan/mylib@2.4.0", "pkg:conan/poco@>=1.0 <2"}
	if !slices.Equal(refs, want) {
		t.Errorf("components = %q, want %q", refs, want)
	}
}

// A conan.lock covers the conanfile.txt beside it, so the ranges of the conanfile are not listed
// and the exact versions are, with the tool requirement left out as dev. A conanfile.py beside a
// lockfile is covered too; one with no lockfile is not read and is reported as failed.
func TestInventoryConan(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "txt", "conanfile.txt"), "[requires]\nzlib/[>=1.2 <2]\nmylib/2.4.0@acme/stable\n[tool_requires]\ncmake/[>=3.25]\n")
	writeFile(t, filepath.Join(root, "txt", "conan.lock"), `{"version":"0.5","requires":["zlib/1.3.1#r%1","mylib/2.4.0@acme/stable#r%1"],"build_requires":["cmake/3.28.1#r%1"]}`)
	writeFile(t, filepath.Join(root, "py", "conanfile.py"), `self.requires("zlib/1.3.1")`)
	writeFile(t, filepath.Join(root, "py", "conan.lock"), `{"version":"0.5","requires":["fmt/10.2.1#r%1"]}`)
	writeFile(t, filepath.Join(root, "lonely", "conanfile.py"), `self.requires("zlib/1.3.1")`)
	writeFile(t, filepath.Join(root, "flat", "conanfile.txt"), "[requires]\nboost/[>=1.80]\nopenssl/3.2.1\n")

	var files []string
	if err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	inv, failed := Inventory(t.Context(), root, Select(files), Options{})

	var failedPaths []string
	for p, err := range failed {
		failedPaths = append(failedPaths, relSlash(root, p))
		if !errors.Is(err, parsers.ErrConanfilePyNotSupported) {
			t.Errorf("%s failed with %v, want ErrConanfilePyNotSupported", p, err)
		}
	}
	if want := []string{"lonely/conanfile.py"}; !slices.Equal(failedPaths, want) {
		t.Errorf("failed = %q, want %q", failedPaths, want)
	}

	got := refs(inv.Components)
	for _, want := range []string{
		"pkg:conan/zlib@1.3.1", "pkg:conan/mylib@2.4.0", // the lock's exact versions
		"pkg:conan/fmt@10.2.1",                              // locked beside a conanfile.py
		"pkg:conan/boost@>=1.80", "pkg:conan/openssl@3.2.1", // no lockfile: the flat conanfile.txt
	} {
		if !slices.Contains(got, want) {
			t.Errorf("%s missing from %q", want, got)
		}
	}
	for _, absent := range []string{"pkg:conan/zlib@>=1.2 <2", "pkg:conan/cmake@3.28.1", "pkg:conan/cmake@>=3.25"} {
		if slices.Contains(got, absent) {
			t.Errorf("%s must not appear (got %q)", absent, got)
		}
	}

	status := map[string]string{}
	for _, r := range inv.Dependencies {
		status[r.Manifest] = fmt.Sprintf("%s/%s", r.Status, r.Reason)
	}
	wantStatus := map[string]string{
		"txt/conanfile.txt": "partial/edges_unknown",
		"py/conanfile.py":   "partial/manifest_missing",
	}
	if !reflect.DeepEqual(status, wantStatus) {
		t.Errorf("roots = %v, want %v", status, wantStatus)
	}
}
