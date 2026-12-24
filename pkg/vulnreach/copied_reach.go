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
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/fragbuild"
	gf "github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/skip"
	engine "github.com/scanoss/reach/vulnreach"
)

// CopiedReach says whether the project runs the vulnerable functions copied into it.
type CopiedReach struct {
	// Verdict is reachable when a chain of calls leads from an entry point of the project to one of
	// the functions, else unknown, or not_analyzed when there is no call graph. It is never
	// unreachable: the graph does not see every way C code is called.
	Verdict engine.Verdict `json:"verdict"`
	// Reason says why Verdict is not reachable.
	Reason string `json:"reason,omitempty"`
	// CallChains lead to the functions, the ones from an entry point first. A chain that starts at
	// code nothing calls does not make the verdict reachable.
	CallChains []engine.Chain `json:"call_chains,omitempty"`
}

// The reasons of a CopiedReach that verdicts of a dependency do not have.
const (
	// ReasonThroughPointer: every route starts at a table that holds the function's address, so
	// what calls it does so through a pointer the graph does not follow.
	ReasonThroughPointer = "called_through_pointer"
	// ReasonNoKnownCallers: no call to the vulnerable functions was found in the project.
	ReasonNoKnownCallers = "no_known_callers"
	// ReasonFunctionNotInGraph: the call graph does not have the function, for example because it is test code.
	ReasonFunctionNotInGraph = "function_not_in_graph"
	// ReasonOnlyVendoredEntry: every entry point that leads to the function is in a directory of
	// other projects' code, such as the example programs a library ships.
	ReasonOnlyVendoredEntry = "only_from_vendored_entry"
	// ReasonProjectTooLarge: no entry point was found, and part of the C and C++ code was left out
	// of the graph because it does not fit in memory.
	ReasonProjectTooLarge = "project_too_large"
	// ReasonGraphFailed: the call graph of the project could not be built.
	ReasonGraphFailed = "graph_failed"
)

// maxCopiedRoutes bounds the routes read of one function to look for one from an entry point.
const maxCopiedRoutes = 256

// maxNativeSource bounds the C and C++ source, in bytes, one graph is built from: the graph takes
// some 30 times as much memory.
const maxNativeSource = 96 << 20

// TraceCopied walks back from every function copied with the flaw to the entry points of the
// project, and sets the Reachability of its entry in copied. The whole tree is the project: a copy
// found only in snippets has no boundary of its own.
func TraceCopied(root string, copied []CopiedCode, maxChains int, includeTests bool) {
	if maxChains <= 0 {
		maxChains = engine.DefaultMaxChains
	}
	var copies []string // the files with a vulnerable function
	for _, c := range copied {
		for _, fn := range c.Functions {
			if fn.State == CopiedVulnerable {
				copies = append(copies, fn.File)
			}
		}
	}
	graphs := map[string]*copiedGraph{}
	var traced []engine.AdvisoryVerdict
	for i := range copied {
		c := &copied[i]
		var found []CopiedReach
		for _, fn := range c.Functions {
			if fn.State != CopiedVulnerable {
				continue
			}
			eco := copiedEcosystem(fn.File)
			if _, built := graphs[eco]; !built {
				g, err := newCopiedGraph(root, eco, copies, includeTests)
				if err != nil {
					slog.Warn("no call graph of the project; who runs its copied code is unknown", "language", eco, "error", err)
				}
				graphs[eco] = g
			}
			found = append(found, graphs[eco].trace(fn))
		}
		if len(found) == 0 {
			continue
		}
		c.Reachability = mergeReach(found, maxChains)
		traced = append(traced, engine.AdvisoryVerdict{CallChains: c.Reachability.CallChains})
	}
	engine.AttachExcerpts(traced, func(string) string { return root })
}

// copiedEcosystem is the call graph a copied file belongs to. codeform.Supported said it reads it.
func copiedEcosystem(file string) string {
	switch strings.ToLower(filepath.Ext(file)) {
	case ".go":
		return fragbuild.EcosystemGo
	case ".py":
		return fragbuild.EcosystemPython
	case ".java":
		return fragbuild.EcosystemJava
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts":
		return fragbuild.EcosystemNode
	case ".rs":
		return fragbuild.EcosystemRust
	case ".rb":
		return fragbuild.EcosystemRuby
	case ".cs":
		return fragbuild.EcosystemCSharp
	}
	return EcosystemNative
}

// copiedReasons are the reasons of an undecided function, the ones with the most to show first.
var copiedReasons = []string{ReasonThroughPointer, ReasonOnlyVendoredEntry, engine.ReasonOnlyFromUncalledCode, gf.UnresolvedReasonDispatch, ReasonProjectTooLarge, ReasonNoKnownCallers, ReasonFunctionNotInGraph, ReasonGraphFailed}

// mergeReach is the answer of an advisory from those of its functions: one that runs is enough.
func mergeReach(found []CopiedReach, maxChains int) *CopiedReach {
	out := &CopiedReach{Verdict: engine.NotAnalyzed, Reason: ReasonGraphFailed}
	for _, r := range found {
		out.CallChains = append(out.CallChains, r.CallChains...)
		switch {
		case out.Verdict == engine.Reachable:
		case r.Verdict == engine.Reachable, slices.Index(copiedReasons, r.Reason) < slices.Index(copiedReasons, out.Reason):
			out.Verdict, out.Reason = r.Verdict, r.Reason
		}
	}
	slices.SortStableFunc(out.CallChains, func(a, b engine.Chain) int {
		return cmp.Or(cmp.Compare(rootRank(a), rootRank(b)), cmp.Compare(len(a.Frames), len(b.Frames)))
	})
	out.CallChains = out.CallChains[:min(len(out.CallChains), maxChains)]
	return out
}

// The kinds of place a chain starts at, the ones that say most first.
const (
	fromEntry = iota
	fromTable
	fromVendoredEntry
	fromUncalled
)

func rootRank(chain engine.Chain) int {
	first := chain.Frames[0]
	switch {
	case strings.Contains(first.Function, varInit):
		return fromTable
	case !isEntry(callgraph.RootKind(chain.RootKind)):
		return fromUncalled
	case vendored(first.File):
		return fromVendoredEntry
	}
	return fromEntry
}

func isEntry(kind callgraph.RootKind) bool {
	return kind == callgraph.RootKindMain || kind == callgraph.RootKindFrameworkEntry
}

// copiedGraph is the call graph of the whole project in one language group.
type copiedGraph struct {
	root   string
	graph  *callgraph.CallGraph
	tracer *callgraph.Tracer
	own    map[string]bool // every package of the graph: all of it is the project
	byFile map[string][]*callgraph.FunctionDecl
	cut    bool // the graph does not have all the code
}

func newCopiedGraph(root, eco string, copies []string, includeTests bool) (*copiedGraph, error) {
	var graph *callgraph.CallGraph
	cut := false
	if eco == EcosystemNative {
		files, err := nativeProjectFiles(root, nil)
		if err != nil {
			return nil, err
		}
		if files, cut = fitNative(root, files, copies, maxNativeSource); cut {
			slog.Warn("the project has too much C and C++ code for one call graph; some directories of other projects are left out")
		}
		relative := make([]string, len(files))
		for i, file := range files {
			relative[i] = relativeTo(root, file)
		}
		keep := components(relative)
		c, cpp := splitNative(files)
		var parts []*callgraph.CallGraph
		for _, part := range []struct {
			eco   string
			files []string
		}{{fragbuild.EcosystemC, c}, {fragbuild.EcosystemCPP, cpp}} {
			if len(part.files) == 0 {
				continue
			}
			pkg := callgraph.PackageDir{Dir: root, ImportPath: nativeModule(root), IncludeFiles: part.files}
			g, err := buildGraph(part.eco, root, []callgraph.PackageDir{pkg}, nil, nil, includeTests, keep...)
			if err != nil {
				return nil, err
			}
			parts = append(parts, g)
		}
		graph = callgraph.LinkNative(nativeMacros(root), parts...)
	} else {
		g, err := buildGraph(eco, root, []callgraph.PackageDir{{Dir: root, ImportPath: rootModule(root, eco)}}, nil, nil, includeTests, components(copies)...)
		if err != nil {
			return nil, err
		}
		graph = g
	}
	out := &copiedGraph{root: root, graph: graph, cut: cut, own: map[string]bool{}, byFile: map[string][]*callgraph.FunctionDecl{}}
	for _, fn := range graph.Functions {
		out.own[fn.ID.Package] = true
		file := out.relative(fn.FilePath)
		out.byFile[file] = append(out.byFile[file], fn)
	}
	out.tracer = callgraph.NewTracer(graph, fragbuild.ExportPackageSeparator(eco))
	out.tracer.SetProjectRoot(root)
	return out, nil
}

// fitNative keeps the files, given by absolute path, that fit in limit bytes, and says whether it
// left any out. The components that hold the copies (relative to root) go first, then the project's
// own code, then the other components, the smallest first.
func fitNative(root string, files, copies []string, limit int64) (kept []string, cut bool) {
	type component struct {
		name  string
		files []string
		sizes []int64
		total int64
	}
	byName := map[string]*component{}
	var total int64
	for _, file := range files {
		info, err := os.Stat(file)
		if err != nil {
			continue
		}
		name := vendoredComponent(relativeTo(root, file))
		c := byName[name]
		if c == nil {
			c = &component{name: name}
			byName[name] = c
		}
		c.files, c.sizes, c.total = append(c.files, file), append(c.sizes, info.Size()), c.total+info.Size()
		total += info.Size()
	}
	if total <= limit {
		return files, false
	}
	first := map[string]int{"": 1}
	for _, file := range copies {
		first[vendoredComponent(file)] = 2
	}
	components := slices.SortedFunc(maps.Values(byName), func(a, b *component) int {
		return cmp.Or(cmp.Compare(first[b.name], first[a.name]), cmp.Compare(a.total, b.total), cmp.Compare(a.name, b.name))
	})
	for _, c := range components {
		if first[c.name] == 0 && c.total > limit {
			break // the rest are larger
		}
		for i, file := range c.files {
			if c.sizes[i] <= limit {
				kept = append(kept, file)
				limit -= c.sizes[i]
			}
		}
	}
	return kept, true
}

// vendoredComponent is the directory of the other project a file belongs to ("deps/zlib" of
// "deps/zlib/src/inflate.c"), "" for the project's own.
func vendoredComponent(file string) string {
	dirs := strings.Split(file, "/")
	dirs = dirs[:len(dirs)-1]
	for i, dir := range dirs {
		if vendoredDirs[strings.ToLower(dir)] {
			return strings.Join(dirs[:min(i+2, len(dirs))], "/")
		}
	}
	return ""
}

// components are the directories of other projects that hold files, given relative to the root.
func components(files []string) []string {
	var out []string
	for _, file := range files {
		if c := vendoredComponent(file); c != "" && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// keptDirs is a skip matcher that reads some directories the defaults leave out: a copy is often
// in vendor/ or third_party/, which hold dependencies that have a graph of their own.
type keptDirs struct {
	skip.SkipMatcher
	root string
	dirs []string // relative to root
}

func keepDirs(root string, dirs []string, matcher skip.SkipMatcher) skip.SkipMatcher {
	if len(dirs) == 0 {
		return matcher
	}
	return keptDirs{matcher, root, dirs}
}

// ShouldSkip takes a path relative to the root, as skip.ShouldSkipUnder gives it.
func (k keptDirs) ShouldSkip(path string, isDir bool) bool {
	path = filepath.ToSlash(path)
	for _, dir := range k.dirs {
		if strings.HasPrefix(path+"/", dir+"/") || isDir && strings.HasPrefix(dir+"/", path+"/") {
			return false
		}
	}
	return skip.ShouldSkipUnder(k.SkipMatcher, k.root, filepath.Join(k.root, path), isDir)
}

// trace is the answer for one function. A nil graph is one that could not be built.
func (g *copiedGraph) trace(fn CopiedFunction) CopiedReach {
	if g == nil {
		return CopiedReach{Verdict: engine.NotAnalyzed, Reason: ReasonGraphFailed}
	}
	target := g.find(fn)
	if target == nil {
		return CopiedReach{Verdict: engine.Unknown, Reason: ReasonFunctionNotInGraph}
	}
	trace := g.tracer.TraceBackCondensed(target.ID, g.own, 0, maxCopiedRoutes)
	out := CopiedReach{Verdict: engine.Unknown, Reason: ReasonNoKnownCallers}
	for _, chain := range trace.Chains {
		found := g.chain(chain, target)
		out.CallChains = append(out.CallChains, found)
		reason := engine.ReasonOnlyFromUncalledCode
		switch rank := rootRank(found); {
		case trace.UnresolvedDispatch: // every route crosses an unresolved call: none is proven
			reason = gf.UnresolvedReasonDispatch
		case rank == fromEntry:
			out.Verdict = engine.Reachable
		case rank == fromTable:
			reason = ReasonThroughPointer
		case rank == fromVendoredEntry:
			reason = ReasonOnlyVendoredEntry
		}
		if slices.Index(copiedReasons, reason) < slices.Index(copiedReasons, out.Reason) {
			out.Reason = reason
		}
	}
	switch {
	case out.Verdict == engine.Reachable:
		out.Reason = ""
	case g.cut && out.Reason != ReasonThroughPointer && out.Reason != gf.UnresolvedReasonDispatch:
		out.Reason = ReasonProjectTooLarge
	}
	return out
}

// find is the function of the graph that fn is: the one of its name there, else the one with its
// lines, because the graph names a constructor or an assigned function its own way.
func (g *copiedGraph) find(fn CopiedFunction) *callgraph.FunctionDecl {
	name := cmp.Or(fn.Local, fn.Function)
	var same *callgraph.FunctionDecl
	nearest := 3 // lines the two may differ in: a decorator or an annotation
	for _, decl := range g.byFile[fn.File] {
		if decl.StartLine > fn.EndLine || decl.EndLine < fn.StartLine {
			continue
		}
		if callgraph.BaseFunctionName(decl.ID.Name) == name {
			return decl
		}
		if off := max(decl.StartLine-fn.StartLine, fn.StartLine-decl.StartLine) + max(decl.EndLine-fn.EndLine, fn.EndLine-decl.EndLine); off < nearest {
			same, nearest = decl, off
		}
	}
	return same
}

func (g *copiedGraph) chain(chain callgraph.CallChain, target *callgraph.FunctionDecl) engine.Chain {
	out := engine.Chain{Target: target.ID.String(), Role: engine.RoleRootCause, RootKind: string(chain.RootKind), Frames: make([]engine.Frame, len(chain.Steps))}
	for i, step := range chain.Steps {
		frame := engine.Frame{Component: appreach.Root.String(), Function: step.Function.String(), Name: cmp.Or(table(step.Function.Name), callgraph.BaseFunctionName(step.Function.Name)), File: g.relative(step.FilePath), Line: step.Line}
		if i < len(chain.Steps)-1 {
			frame.CallSiteLine = step.Line
			if decl := g.graph.Functions[frame.Function]; decl != nil {
				frame.Line = decl.StartLine
			}
		}
		out.Frames[i] = frame
	}
	return out
}

// varInit starts the name of the synthetic function that holds a file's file-scope initializers.
const varInit = "<varinit:"

// table is the name of the file whose file-scope initializers the graph holds in the synthetic
// function name ("<varinit:ftp>"), "" for any other function.
func table(name string) string {
	file, ok := strings.CutPrefix(name, varInit)
	if !ok {
		return ""
	}
	return strings.TrimSuffix(file, ">")
}

func (g *copiedGraph) relative(file string) string { return relativeTo(g.root, file) }

func relativeTo(root, file string) string {
	if rel, err := filepath.Rel(root, file); err == nil && filepath.IsAbs(file) {
		file = rel
	}
	return filepath.ToSlash(file)
}
