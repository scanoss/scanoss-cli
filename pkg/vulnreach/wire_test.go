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
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/fragbuild"
	gf "github.com/scanoss/reach/graphfrag"
)

// received is doc as the server decodes it.
func received(t *testing.T, doc *gf.GraphFragmentExport) *gf.GraphFragmentExport {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	out := &gf.GraphFragmentExport{}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatal(err)
	}
	return out
}

func liveOf(doc *gf.GraphFragmentExport) (map[string]bool, bool) {
	frag := doc.ToFragment(gf.ComponentKey{})
	return gf.LiveFunctions(&frag)
}

// assertSameToTheEngine fails unless the engine rebuilds the same application from the compact
// document as from the whole one: the fragment it stitches from and the code it reads as live.
func assertSameToTheEngine(t *testing.T, doc *gf.GraphFragmentExport) *gf.GraphFragmentExport {
	t.Helper()
	whole := received(t, doc)
	wire, err := wireCallSites(doc)
	if err != nil {
		t.Fatal(err)
	}
	sent := received(t, wire)
	wantLive, wantOK := liveOf(received(t, whole))
	gotLive, gotOK := liveOf(received(t, sent))
	if wantOK != gotOK || !reflect.DeepEqual(wantLive, gotLive) {
		t.Errorf("live functions: %d (%v), want %d (%v)", len(gotLive), gotOK, len(wantLive), wantOK)
	}
	root := appreach.Root
	want, got := appreach.ApplicationFragment(root, whole), appreach.ApplicationFragment(root, sent)
	// The engine lists a package's imports in the order it walks a map: the order says nothing.
	for _, imports := range []map[string][]string{want.GoImports, got.GoImports} {
		for _, paths := range imports {
			slices.Sort(paths)
		}
	}
	wv, gv := reflect.ValueOf(want), reflect.ValueOf(got)
	for i := range wv.NumField() {
		if name := wv.Type().Field(i).Name; !reflect.DeepEqual(wv.Field(i).Interface(), gv.Field(i).Interface()) {
			t.Errorf("the engine reads another %s", name)
		}
	}
	return wire
}

func TestWireCallSitesKeepsWhatTheEngineReads(t *testing.T) {
	projects := map[string]string{
		"goproject":                               fragbuild.EcosystemGo,
		"pyproject":                               fragbuild.EcosystemPython,
		"e2e-real/projects/go-reach":              fragbuild.EcosystemGo,
		"e2e-real/projects/go-dead":               fragbuild.EcosystemGo,
		"e2e-real/projects/py-reach":              fragbuild.EcosystemPython,
		"e2e-real/projects/java-reach":            fragbuild.EcosystemJava,
		"e2e-real/projects/npm-transitive-reach":  fragbuild.EcosystemNode,
		"e2e-real/projects/ruby-transitive-reach": fragbuild.EcosystemRuby,
		"e2e-real/projects/csharp-direct-reach":   fragbuild.EcosystemCSharp,
		"e2e-real/projects/rust-transitive-reach": fragbuild.EcosystemRust,
	}
	for name, eco := range projects {
		t.Run(name, func(t *testing.T) {
			root, err := filepath.Abs(filepath.Join("testdata", name))
			if err != nil {
				t.Fatal(err)
			}
			doc, err := projectCallSites(root, eco, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.ExternalCalls) == 0 {
				t.Fatal("the project calls nothing")
			}
			wire := assertSameToTheEngine(t, doc)
			if wire.SourceLines != nil || wire.CallAnchors != nil {
				t.Error("the request carries source lines")
			}
		})
	}
}

// A project of one's own, larger than a fixture: VULNREACH_WIRE_ROOT and VULNREACH_WIRE_ECOSYSTEM.
func TestWireCallSitesOnAProject(t *testing.T) {
	root, eco := os.Getenv("VULNREACH_WIRE_ROOT"), os.Getenv("VULNREACH_WIRE_ECOSYSTEM")
	if root == "" {
		t.Skip("VULNREACH_WIRE_ROOT not set")
	}
	doc, err := projectCallSites(root, eco, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(doc)
	after, _ := json.Marshal(assertSameToTheEngine(t, doc))
	t.Logf("%d calls, %d bytes, sent %d", len(doc.ExternalCalls), len(before), len(after))
	if out := os.Getenv("VULNREACH_WIRE_OUT"); out != "" {
		_ = os.WriteFile(out, after, 0o600)
	}
}

// An edge to a function the document does not list keeps its keys, and a call answered by two
// targets keeps its arguments on both.
func TestWireCallSitesKeepsUnlistedFunctionsAndSharedArguments(t *testing.T) {
	entry := func() *gf.GraphFragmentCallSite {
		return &gf.GraphFragmentCallSite{Line: 3, Parameters: []gf.GraphFragmentParameter{{ArgumentExpression: "x", SourceNodes: []gf.GraphFragmentSourceNode{
			{Type: "VALUE", Value: "1", Location: &gf.GraphFragmentSourceLoc{FilePath: "a.go", Line: 2}},
			{Type: "VALUE", Value: "2", Location: &gf.GraphFragmentSourceLoc{FilePath: "b.go", Line: 9}},
			{Type: "VALUE", Value: "3", Location: &gf.GraphFragmentSourceLoc{Line: 7}},
		}}}}
	}
	assertSameToTheEngine(t, &gf.GraphFragmentExport{
		SchemaVersion: gf.SchemaVersion,
		ScanMetadata:  gf.GraphFragmentScanMetadata{Ecosystem: "go", RootModule: "m", EntryKinds: true, DeadIfUncalled: true},
		Functions: []gf.GraphFragmentFunction{
			{Key: "m.main", FunctionName: "m.main", FilePath: "a.go", EntryKind: "main"},
			{Key: "m.dead", FunctionName: "m.dead", FilePath: "a.go", DeadIfUncalled: true},
			{Key: "m.(T).run", FunctionName: "m.T.run", Package: "m", Type: "T", Name: "run", FilePath: "b.go"},
		},
		InternalEdges: []gf.GraphFragmentEdge{
			{CallerKey: "m.main", CalleeKey: "elsewhere.f", Line: 1}, {CallerKey: "elsewhere.f", CalleeKey: "m.dead", Line: 2},
			{CallerKey: "m.main", CalleeKey: "elsewhere.f", Line: 5},
		},
		ExternalCalls: []gf.GraphFragmentExternal{
			{CallerKey: "m.dead", TargetKey: "lib.A", Line: 3, StartCol: 1, EndCol: 4, Arity: 1, EntryCall: entry()},
			{CallerKey: "m.dead", TargetKey: "lib.B", Line: 3, StartCol: 1, EndCol: 4, Arity: 1, EntryCall: entry()},
			{CallerKey: "m.dead", TargetKey: "lib.C", Line: 3, StartCol: 1, EndCol: 4, Arity: 1},
		},
		Imports: map[string][]gf.GraphFragmentImport{"a.go": {{Module: "lib", Line: 1, Text: "lib"}}, "c/c.go": {{Module: "fmt"}}, "b.go": {}},
	})
}
