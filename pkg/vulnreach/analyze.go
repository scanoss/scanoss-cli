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
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/fragbuild"
	gf "github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/javaruntime"
	"github.com/scanoss/reach/skip"
	engine "github.com/scanoss/reach/vulnreach"
)

// Options configure Analyze.
type Options struct {
	// Cards are the vulnerability cards to answer with.
	Cards *engine.CardSet
	// Sources say where dependency sources are looked up.
	Sources SourceOptions
	// MaxChains caps the call chains kept per advisory (default engine.DefaultMaxChains).
	MaxChains int
	// IncludeTests also reads test files, of the project and of its dependencies.
	IncludeTests bool
	// Workers bound the dependency graphs built at once (default 4).
	Workers int
}

// GraphStatus says whether a dependency the analysis needed has a call graph. A dependency
// without one is unknown for every advisory it has, never unreachable.
type GraphStatus struct {
	Purl    string `json:"purl"`
	Version string `json:"version"`
	Graph   bool   `json:"graph"`
	// Reason says why there is no graph.
	Reason string `json:"reason,omitempty"`
}

// Report is the answer for a project: the engine's verdicts and what the analysis could not do.
type Report struct {
	// Verdicts are one per dependency and advisory, sorted by dependency then advisory.
	Verdicts []engine.AdvisoryVerdict `json:"verdicts"`
	// NotAffectedVersion are advisories with a card whose ranges exclude the dependency's version.
	NotAffectedVersion []engine.NotAffectedVersion `json:"not_affected_version,omitempty"`
	Summary            map[engine.Verdict]int      `json:"summary"`
	// Skipped are the dependencies that could not be pinned to one version.
	Skipped []Skipped `json:"skipped,omitempty"`
	// Graphs lists the dependencies whose graph the analysis needed, and whether it had one.
	Graphs []GraphStatus `json:"graphs,omitempty"`
	// InvalidCards are the cards that failed validation. They are not analyzed.
	InvalidCards []string `json:"invalid_cards,omitempty"`
}

// Analyze answers, for each advisory with a card that applies to a dependency of closure,
// whether the project at root reaches it. Dependencies are grouped by ecosystem; each group is
// stitched once, over the project's call sites and the graphs of the dependencies that have
// cards and of those that lead to them.
func Analyze(ctx context.Context, root string, closure Closure, opts Options) (*Report, error) {
	if opts.Cards == nil {
		opts.Cards = &engine.CardSet{}
	}
	if opts.Workers <= 0 {
		opts.Workers = 4
	}
	sources := NewSources(root, opts.Sources)
	defer sources.Close()

	report := &Report{Summary: map[engine.Verdict]int{}, Skipped: closure.Skipped}
	for _, invalid := range opts.Cards.Invalid {
		report.InvalidCards = append(report.InvalidCards, invalid.Error())
	}
	groups := map[string][]appreach.Dependency{}
	for _, d := range closure.Dependencies {
		eco := graphEcosystem(d.Purl)
		groups[eco] = append(groups[eco], d)
	}
	ecosystems := make([]string, 0, len(groups))
	for eco := range groups {
		ecosystems = append(ecosystems, eco)
	}
	sort.Strings(ecosystems)
	for _, eco := range ecosystems {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := analyzeGroup(ctx, report, root, eco, groups[eco], sources, opts); err != nil {
			return nil, fmt.Errorf("vulnreach: %s: %w", cmp.Or(eco, "other"), err)
		}
	}
	report.Verdicts = append(report.Verdicts, SkippedVerdicts(closure.Skipped, opts.Cards)...)
	for _, v := range report.Verdicts {
		report.Summary[v.Verdict]++
	}
	sort.SliceStable(report.Verdicts, func(i, j int) bool {
		a, b := report.Verdicts[i], report.Verdicts[j]
		return cmp.Or(cmp.Compare(a.Purl, b.Purl), cmp.Compare(a.Advisory, b.Advisory)) < 0
	})
	sort.SliceStable(report.Graphs, func(i, j int) bool { return report.Graphs[i].Purl < report.Graphs[j].Purl })
	return report, nil
}

// analyzeGroup runs the engine over the dependencies of one ecosystem and adds its verdicts.
func analyzeGroup(ctx context.Context, report *Report, root, eco string, deps []appreach.Dependency, sources *Sources, opts Options) error {
	// Edges to another ecosystem are no route the project's call graph can follow.
	deps = slices.Clone(deps)
	inGroup := map[string]bool{}
	for _, d := range deps {
		inGroup[d.Purl] = true
	}
	for i := range deps {
		deps[i].Requires = slices.DeleteFunc(slices.Clone(deps[i].Requires), func(p string) bool { return !inGroup[p] })
	}
	// The engine needs one direct dependency; a group with none the manifests declare (a closure
	// whose only edges are lockfile ones) is analyzed as if every member were direct, which can
	// only add routes.
	if !slices.ContainsFunc(deps, func(d appreach.Dependency) bool { return d.Direct }) {
		for i := range deps {
			deps[i].Direct = true
		}
	}

	candidates := Select(deps, opts.Cards)
	in := engine.Input{Dependencies: deps, Cards: opts.Cards, MaxChains: opts.MaxChains,
		CallSites: &gf.GraphFragmentExport{SchemaVersion: gf.SchemaVersion}}
	if need := GraphsNeeded(deps, candidates); len(need) > 0 && eco != "" {
		fragments, callSites, statuses, err := buildFragments(ctx, root, eco, deps, need, sources, opts)
		if err != nil {
			return err
		}
		in.Fragments, in.CallSites = fragments, callSites
		report.Graphs = append(report.Graphs, statuses...)
	} else if len(need) > 0 {
		for _, p := range need {
			d := depByPurl(deps, p)
			report.Graphs = append(report.Graphs, GraphStatus{Purl: d.Purl, Version: d.Version, Reason: "no call graph for this ecosystem"})
		}
	}
	out, err := engine.Analyze(ctx, in)
	if err != nil {
		return err
	}
	report.Verdicts = append(report.Verdicts, out.Verdicts...)
	report.NotAffectedVersion = append(report.NotAffectedVersion, out.NotAffectedVersion...)
	return nil
}

func depByPurl(deps []appreach.Dependency, purl string) appreach.Dependency {
	for _, d := range deps {
		if d.Purl == purl {
			return d
		}
	}
	return appreach.Dependency{Purl: purl}
}

// located is a dependency and where its source is, or why it has none.
type located struct {
	dep appreach.Dependency
	src Located
	err error
}

// buildFragments builds the graph of every dependency in need that has a source, and the
// project's call sites into them.
func buildFragments(ctx context.Context, root, eco string, deps []appreach.Dependency, need []string, sources *Sources, opts Options) (map[engine.ComponentKey]engine.Fragment, *gf.GraphFragmentExport, []GraphStatus, error) {
	found := make([]located, len(need))
	for i, p := range need {
		d := depByPurl(deps, p)
		found[i] = located{dep: d}
		found[i].src, found[i].err = sources.Locate(ctx, d)
		if found[i].err != nil {
			slog.Warn("dependency source not found; its advisories are unknown", "dependency", d.Purl+"@"+d.Version, "reason", found[i].err)
		}
	}

	fragments := map[engine.ComponentKey]engine.Fragment{}
	statuses := make([]GraphStatus, len(found))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, opts.Workers)
	for i := range found {
		statuses[i] = GraphStatus{Purl: found[i].dep.Purl, Version: found[i].dep.Version}
		if found[i].err != nil {
			statuses[i].Reason = found[i].err.Error()
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			key := engine.ComponentKey{Purl: found[i].dep.Purl, Version: found[i].dep.Version}
			frag, err := dependencyFragment(eco, key, found[i].src, opts.IncludeTests)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				statuses[i].Reason = err.Error()
				slog.Warn("dependency graph failed; its advisories are unknown", "dependency", key.Purl+"@"+key.Version, "error", err)
				return
			}
			fragments[key] = frag
			statuses[i].Graph = true
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}

	var withSource []Located
	for _, f := range found {
		if f.err == nil {
			withSource = append(withSource, f.src)
		}
	}
	callSites, err := projectCallSites(root, eco, withSource, opts.IncludeTests)
	if err != nil {
		return nil, nil, nil, err
	}
	return fragments, callSites, statuses, nil
}

// dependencyFragment is the graph fragment of one dependency, built from its source. The
// dependency is the project of its own build, as when the mining service builds the stored
// graph: a versioned package is read as a dependency of the project instead (its re-exports
// and wildcard imports are not resolved), so its fragment would differ from the stored one.
func dependencyFragment(eco string, key engine.ComponentKey, src Located, includeTests bool) (engine.Fragment, error) {
	pkg := src.packageDir()
	pkg.Version = ""
	graph, err := buildGraph(eco, src.Dir, []callgraph.PackageDir{pkg}, nil, nil, includeTests)
	if err != nil {
		return engine.Fragment{}, err
	}
	export := fragbuild.Build(fragbuild.Input{Graph: graph, Ecosystem: eco, RootModule: src.ImportPath, ProjectRoot: src.Dir})
	return export.ToFragment(key), nil
}

// projectCallSites builds the call graph of the project's own source, typed by the dependencies
// whose source was found, and returns its fragment: the calls it makes into them.
func projectCallSites(root, eco string, deps []Located, includeTests bool) (*gf.GraphFragmentExport, error) {
	module := rootModule(root, eco)
	var typeOnly []callgraph.PackageDir
	var goRoots []callgraph.GoSourceRoot
	for _, d := range deps {
		switch eco {
		case fragbuild.EcosystemPython:
			t := d.packageDir()
			t.Version = "type-only"
			typeOnly = append(typeOnly, t)
		case fragbuild.EcosystemJava:
			if d.Jar != "" {
				typeOnly = append(typeOnly, callgraph.PackageDir{Dir: filepath.Dir(d.Jar), ImportPath: strings.TrimSuffix(filepath.Base(d.Jar), ".jar"), CompiledArtifactPath: d.Jar})
			}
		case fragbuild.EcosystemGo:
			goRoots = append(goRoots, callgraph.GoSourceRoot{Dir: d.Dir, Module: d.ImportPath})
		}
	}
	graph, err := buildGraph(eco, root, []callgraph.PackageDir{{Dir: root, ImportPath: module}}, typeOnly, goRoots, includeTests)
	if err != nil {
		return nil, err
	}
	export := fragbuild.Build(fragbuild.Input{Graph: graph, Ecosystem: eco, RootModule: module, ProjectRoot: root})
	return &export, nil
}

// buildGraph builds the call graph of packages with the ecosystem's parser and type resolver.
func buildGraph(eco, dir string, packages, typeOnly []callgraph.PackageDir, goRoots []callgraph.GoSourceRoot, includeTests bool) (*callgraph.CallGraph, error) {
	parser := callgraph.NewParserForEcosystem(eco, callgraph.WithIncludeTests(includeTests))
	if parser == nil {
		return nil, fmt.Errorf("no call graph for %s", eco)
	}
	builder := callgraph.NewBuilderForEcosystem(eco, parser)
	patterns := skip.DefaultPatternsForTarget(dir)
	if !includeTests {
		// The parser only drops test files by name; test folders need the skip patterns.
		patterns = skip.WithDefaultTestPatterns(patterns)
	}
	builder.SetSkipMatcher(skip.NewMatcher(patterns, true))
	switch resolver := callgraph.NewTypeResolverForEcosystem(eco, javaruntime.Config{}); {
	case eco == fragbuild.EcosystemGo:
		roots := append([]callgraph.GoSourceRoot{}, goRoots...)
		if goroot := goRoot(); goroot != "" {
			roots = append(roots, callgraph.GoSourceRoot{Dir: filepath.Join(goroot, "src")})
		}
		builder.SetTypeResolver(callgraph.NewGoSourceTypeResolver(roots))
	case resolver != nil:
		builder.SetTypeResolver(resolver)
	}
	graph, err := builder.BuildFromDirectories(packages, typeOnly)
	if err != nil {
		return nil, fmt.Errorf("build call graph: %w", err)
	}
	return graph, nil
}

func goRoot() string {
	out, err := exec.Command("go", "env", "GOROOT").Output() // #nosec G204 -- fixed command
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

var goModuleLine = regexp.MustCompile(`(?m)^\s*module\s+("?)([^\s"]+)("?)`)

// rootModule is the module or package name the project declares, when the ecosystem names one.
func rootModule(root, eco string) string {
	switch eco {
	case fragbuild.EcosystemGo:
		if raw, err := os.ReadFile(filepath.Join(root, "go.mod")); err == nil { // #nosec G304 -- the project's go.mod
			if m := goModuleLine.FindSubmatch(raw); m != nil {
				return string(m[2])
			}
		}
	case fragbuild.EcosystemNode:
		if raw, err := os.ReadFile(filepath.Join(root, "package.json")); err == nil { // #nosec G304 -- the project's package.json
			var pkg struct{ Name string }
			if json.Unmarshal(raw, &pkg) == nil {
				return pkg.Name
			}
		}
	}
	return ""
}
