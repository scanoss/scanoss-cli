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
	// Only, when not nil, restricts the analysis to the dependencies it names (versionless
	// purls): only their advisories are answered, and graphs are built only for them and for
	// the dependencies that lead to them. The closure, and so its edges, stays whole, which is
	// what keeps the stitch correct. Unpinned dependencies are still answered. An empty, non-nil
	// set answers none of the closure.
	Only map[string]bool
	// KnownAdvisories are the advisory ids known to affect the component copies of the native
	// group, by "purl@version": from the scan results, and in online mode from the SCANOSS
	// vulnerabilities API. One no card covers is reported not_analyzed (no_card). The other
	// groups do not read them.
	KnownAdvisories map[string][]string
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
	// VulnRulesVersion is the version of the vulnerability cards: in online mode, the one the
	// SCANOSS API answered with, which covers the verdicts the server gave (those answered
	// locally come from the cards the run loaded); offline, the release of the cards the run
	// loaded. Empty for cards read from a directory.
	VulnRulesVersion string `json:"vuln_rules_version,omitempty"`
	// Online records how the online mode answered: how many dependencies the server and this
	// machine each answered. Nil in offline mode.
	Online *OnlineStats `json:"online,omitempty"`
	// ListAll makes the table list every verdict: by default undecided ones are counted by
	// reason when there are many.
	ListAll bool `json:"-"`
	// ParkedCards are the verdicts whose card vuln_rules parked (reason card_parked), with the
	// reason it was parked for when the card says it.
	ParkedCards []ParkedCard `json:"parked_cards,omitempty"`
	// NPMCopyMismatches qualify the raw chains without changing verdicts or --fail-on.
	NPMCopyMismatches []NPMCopyMismatch `json:"npm_copy_mismatches,omitempty"`
	// CopiedCode says, for components the scan found only in snippets, whether the copied code has
	// the flaw of an advisory or its fix. It is no verdict: Summary and --fail-on do not count it.
	CopiedCode []CopiedCode `json:"copied_code,omitempty"`
}

// NPMCopyMismatch identifies an edge contradicted by the lockfile. Both indices
// are zero-based, into verdicts and that verdict's call_chains respectively.
type NPMCopyMismatch struct {
	VerdictIndex  int    `json:"verdict_index"`
	ChainIndex    int    `json:"chain_index"`
	Purl          string `json:"purl"`
	Version       string `json:"version"`
	Advisory      string `json:"advisory"`
	From          string `json:"from"`
	To            string `json:"to"`
	LockedVersion string `json:"locked_version"`
}

// Rebuild after merging online and local results: sorting can change verdict indices.
func (r *Report) checkNPMCopies(c Closure) {
	r.NPMCopyMismatches = nil
	if len(c.npmCopies) == 0 {
		return
	}
	for i, v := range r.Verdicts {
		for j, chain := range v.CallChains {
			for k := 1; k < len(chain.Frames); k++ {
				hop := npmHop{chain.Frames[k-1].Component, chain.Frames[k].Component}
				if locked := c.npmCopies[hop]; locked != "" {
					r.NPMCopyMismatches = append(r.NPMCopyMismatches, NPMCopyMismatch{
						VerdictIndex: i, ChainIndex: j, Purl: v.Purl, Version: v.Version, Advisory: v.Advisory,
						From: hop.from, To: hop.to, LockedVersion: locked,
					})
				}
			}
		}
	}
}

// ParkedCard is a verdict whose card vuln_rules parked.
type ParkedCard struct {
	Purl     string `json:"purl"`
	Version  string `json:"version"`
	Advisory string `json:"advisory"`
	// ParkReason is the gate's reason (targets_not_in_fix, unadjudicated_flagged, ...).
	ParkReason string `json:"park_reason,omitempty"`
}

// ReasonCardParked is the reason of a not_analyzed verdict whose card vuln_rules parked: the
// generator wrote it, but it could not be confirmed, so it gives no verdict. reach itself says
// no_sink for it.
const ReasonCardParked = "card_parked"

// parkedNoSink is in the no_sink text vuln_rules writes on a parked card (ParkedWhy, "No card:
// the generated card could not be confirmed automatically (<reason>), so ..."): a card the
// generator wrote but that could not be confirmed, which gives no verdict.
const parkedNoSink = "could not be confirmed automatically"

// noteNoSink turns the no_sink verdicts whose card vuln_rules parked into card_parked ones, and
// lists them in ParkedCards. The card is the one filed under the verdict's purl or, as
// renamedCards copies it, under another owner of the same repository. This is the one place a
// parked card is told apart: every output format reads the reason it sets.
func noteNoSink(report *Report, cards *engine.CardSet) {
	if cards == nil {
		return
	}
	for i, v := range report.Verdicts {
		if v.Reason != engine.ReasonNoSink {
			continue
		}
		purl, text := canonicalPurl(v.Purl), ""
		for _, c := range cards.Cards {
			if c.Provenance.NoSink == "" || (c.Advisory != v.Advisory && !slices.Contains(c.Aliases, v.Advisory)) {
				continue
			}
			if p := canonicalPurl(c.PURL); p == purl {
				text = c.Provenance.NoSink
				break
			} else if text == "" && otherOwner(p, purl) {
				text = c.Provenance.NoSink
			}
		}
		if !strings.Contains(text, parkedNoSink) {
			continue
		}
		report.Verdicts[i].Reason = ReasonCardParked
		report.ParkedCards = append(report.ParkedCards, ParkedCard{
			Purl: v.Purl, Version: v.Version, Advisory: v.Advisory, ParkReason: parkReason(text),
		})
	}
}

// parkReason is the gate's reason in a parked card's no_sink text: the words in the parentheses
// after parkedNoSink, or "" when there are none.
func parkReason(text string) string {
	_, after, _ := strings.Cut(text, parkedNoSink)
	after = strings.TrimSpace(after)
	if !strings.HasPrefix(after, "(") {
		return ""
	}
	reason, _, ok := strings.Cut(after[1:], ")")
	if !ok {
		return ""
	}
	return strings.TrimSpace(reason)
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
	groups, ecosystems := groupByEcosystem(closure.Dependencies)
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
	attachExcerpts(ctx, report.Verdicts, root, closure.Dependencies, sources)
	noteNoSink(report, opts.Cards)
	report.checkNPMCopies(closure)
	return report, nil
}

// groupByEcosystem splits the closure by the call-graph ecosystem of its members ("" for those
// no parser covers), and returns the ecosystems sorted.
func groupByEcosystem(deps []appreach.Dependency) (map[string][]appreach.Dependency, []string) {
	groups := map[string][]appreach.Dependency{}
	for _, d := range deps {
		eco := graphEcosystem(d.Purl)
		groups[eco] = append(groups[eco], d)
	}
	ecosystems := make([]string, 0, len(groups))
	for eco := range groups {
		ecosystems = append(ecosystems, eco)
	}
	sort.Strings(ecosystems)
	return groups, ecosystems
}

// normalizeGroup returns deps of one ecosystem as the engine takes them: with the edges that
// leave the ecosystem dropped, since no route of the project's call graph follows them, and
// with every member direct when the manifests declare none, which can only add routes.
func normalizeGroup(deps []appreach.Dependency) []appreach.Dependency {
	deps = slices.Clone(deps)
	inGroup := map[string]bool{}
	for _, d := range deps {
		inGroup[d.Purl] = true
	}
	for i := range deps {
		deps[i].Requires = slices.DeleteFunc(slices.Clone(deps[i].Requires), func(p string) bool { return !inGroup[p] })
	}
	// The engine needs one direct dependency; a group with none the manifests declare is
	// analyzed as if every member were direct.
	if !slices.ContainsFunc(deps, func(d appreach.Dependency) bool { return d.Direct }) {
		for i := range deps {
			deps[i].Direct = true
		}
	}
	return deps
}

// restrictCards keeps the cards whose package is one of only.
func restrictCards(cards *engine.CardSet, only map[string]bool) *engine.CardSet {
	out := &engine.CardSet{Invalid: cards.Invalid, Matcher: cards.Matcher}
	for _, c := range cards.Cards {
		if only[canonicalPurl(c.PURL)] {
			out.Cards = append(out.Cards, c)
		}
	}
	return out
}

// analyzeGroup runs the engine over the dependencies of one ecosystem and adds its verdicts.
func analyzeGroup(ctx context.Context, report *Report, root, eco string, deps []appreach.Dependency, sources *Sources, opts Options) error {
	deps = normalizeGroup(deps)
	var known map[string][]string
	if eco == EcosystemNative {
		known = opts.KnownAdvisories
		// A copy named after a repository's old owner takes the cards of its current name
		// (and the reverse) when the API lists their advisories for it.
		opts.Cards = renamedCards(opts.Cards, deps, known)
	}
	if opts.Only != nil {
		opts.Cards = restrictCards(opts.Cards, opts.Only)
		known = restrictKnown(known, opts.Only)
		if len(opts.Cards.Cards) == 0 && len(known) == 0 {
			return nil
		}
	}
	candidates := Select(deps, opts.Cards)
	in := engine.Input{Dependencies: deps, Cards: opts.Cards, MaxChains: opts.MaxChains,
		CallSites: &gf.GraphFragmentExport{SchemaVersion: gf.SchemaVersion}}
	var located map[engine.ComponentKey]Located
	if need := GraphsNeeded(deps, candidates); len(need) > 0 && eco != "" {
		fragments, callSites, statuses, found, err := buildFragments(ctx, root, eco, deps, need, sources, opts)
		if err != nil {
			return err
		}
		in.Fragments, in.CallSites, located = fragments, callSites, found
		report.Graphs = append(report.Graphs, statuses...)
	} else if len(need) > 0 {
		for _, p := range need {
			d := depByPurl(deps, p)
			report.Graphs = append(report.Graphs, GraphStatus{Purl: d.Purl, Version: d.Version, Reason: "no call graph for this ecosystem"})
		}
	}
	if eco == EcosystemNative {
		nativeInput(&in, root, located, known)
	}
	out, err := engine.Analyze(ctx, in)
	if err != nil {
		return err
	}
	if eco == EcosystemNative {
		unreachableDefinedInProject(out.Verdicts, in.CallSites)
	}
	report.Verdicts = append(report.Verdicts, out.Verdicts...)
	report.NotAffectedVersion = append(report.NotAffectedVersion, out.NotAffectedVersion...)
	return nil
}

// restrictKnown keeps the known advisories of the packages of only.
func restrictKnown(known map[string][]string, only map[string]bool) map[string][]string {
	var out map[string][]string
	for key, ids := range known {
		if i := strings.LastIndex(key, "@"); i > 0 && only[key[:i]] {
			if out == nil {
				out = map[string][]string{}
			}
			out[key] = ids
		}
	}
	return out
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
// project's call sites into them. It also returns where each dependency with a graph was found.
func buildFragments(ctx context.Context, root, eco string, deps []appreach.Dependency, need []string, sources *Sources, opts Options) (map[engine.ComponentKey]engine.Fragment, *gf.GraphFragmentExport, []GraphStatus, map[engine.ComponentKey]Located, error) {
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
	located := map[engine.ComponentKey]Located{}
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
			located[key] = found[i].src
			statuses[i].Graph = true
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, nil, err
	}
	if eco == EcosystemNative {
		callSites, err := nativeProjectCallSites(root, sources, opts.IncludeTests)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		return fragments, callSites, statuses, located, nil
	}

	var withSource []Located
	for _, f := range found {
		if f.err == nil {
			withSource = append(withSource, f.src)
		}
	}
	callSites, err := projectCallSites(root, eco, withSource, opts.IncludeTests)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return fragments, callSites, statuses, located, nil
}

// dependencyFragment is the graph fragment of one dependency, built from its source. The
// dependency is the project of its own build, as when the mining service builds the stored
// graph: a versioned package is read as a dependency of the project instead (its re-exports
// and wildcard imports are not resolved), so its fragment would differ from the stored one.
func dependencyFragment(eco string, key engine.ComponentKey, src Located, includeTests bool) (engine.Fragment, error) {
	if eco == EcosystemNative {
		export, err := nativeExport(src.Dir, src.ImportPath, src.IncludeFiles, includeTests)
		if err != nil {
			return engine.Fragment{}, err
		}
		return export.ToFragment(key), nil
	}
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
// keep are directories, relative to dir, read although the default exclusions leave them out.
func buildGraph(eco, dir string, packages, typeOnly []callgraph.PackageDir, goRoots []callgraph.GoSourceRoot, includeTests bool, keep ...string) (*callgraph.CallGraph, error) {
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
	builder.SetSkipMatcher(keepDirs(dir, keep, skip.NewMatcher(patterns, true)))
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
