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

package aiusage

import (
	"path/filepath"
	"strings"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/fragbuild"

	"github.com/scanoss/scanoss.go/pkg/sbom"
)

// reachability decides, from the call graph, whether a finding's function runs from an entry
// point of the scanned code.
type reachability struct {
	root   string
	graph  *callgraph.CallGraph
	tracer *callgraph.Tracer
	memo   map[string]verdict
}

type verdict struct {
	status string
	entry  *sbom.AIEntryPoint
}

func newReachability(root, ecosystem string, graph *callgraph.CallGraph) *reachability {
	tracer := callgraph.NewTracer(graph, fragbuild.ExportPackageSeparator(ecosystem))
	tracer.SetProjectRoot(root)
	return &reachability{root: root, graph: graph, tracer: tracer, memo: map[string]verdict{}}
}

// of returns the verdict for the function callerKey. The scanned code is the application, so a
// chain to a program or framework entry point makes a finding reachable; a chain that needs a
// name-only call, or a walk the depth limit cut, leaves it unknown; no chain makes it unreachable.
func (r *reachability) of(callerKey string) verdict {
	if v, ok := r.memo[callerKey]; ok {
		return v
	}
	v := r.trace(callerKey)
	r.memo[callerKey] = v
	return v
}

func (r *reachability) trace(callerKey string) verdict {
	fn := r.graph.Functions[callerKey]
	if fn == nil {
		return verdict{status: sbom.AIUnknown}
	}
	// Top-level code runs when its file is run or imported.
	if fn.ID.Name == moduleFunctionName {
		return verdict{status: sbom.AIReachable, entry: &sbom.AIEntryPoint{File: r.relative(fn.FilePath), Line: 1, Kind: "module"}}
	}
	if mark, ok := r.tracer.EntryPoint(fn, nil); ok {
		return verdict{status: sbom.AIReachable, entry: &sbom.AIEntryPoint{File: r.relative(fn.FilePath), Line: fn.StartLine, Kind: entryKind(string(mark.Kind), mark.Framework, mark.HTTP), Route: mark.Route}}
	}
	trace := r.tracer.TraceBackCondensed(fn.ID, nil, 0, 1)
	switch {
	case trace.UnresolvedDispatch:
		return verdict{status: sbom.AIUnknown}
	case len(trace.Chains) == 0 && trace.DepthLimited:
		return verdict{status: sbom.AIUnknown}
	case len(trace.Chains) == 0:
		return verdict{status: sbom.AIUnreachable}
	}
	chain := trace.Chains[0]
	if len(chain.Steps) == 0 {
		return verdict{status: sbom.AIUnknown}
	}
	switch chain.RootKind {
	case callgraph.RootKindMain, callgraph.RootKindFrameworkEntry:
	default:
		// The chain starts at code nothing calls and no catalog recognizes: dead code, or an
		// entry point the engine does not know.
		return verdict{status: sbom.AIUnknown}
	}
	head := chain.Steps[0]
	line, route, kind := head.Line, "", string(chain.RootKind)
	if decl := r.graph.Functions[head.Function.String()]; decl != nil {
		if decl.StartLine > 0 {
			line = decl.StartLine
		}
		route, kind = decl.EntryRoute, entryKind(kind, decl.EntryFramework, decl.EntryHTTP)
	}
	return verdict{status: sbom.AIReachable, entry: &sbom.AIEntryPoint{File: r.relative(head.FilePath), Line: line, Kind: kind, Route: route}}
}

// agentToolFrameworks are the reach entry-point frameworks whose entries are tools an agent calls.
var agentToolFrameworks = map[string]bool{"langchain": true, "mcp": true, "openai-agents": true, "crewai": true}

// maxToolChains bounds the chains searched for one that starts at an agent tool.
const maxToolChains = 32

// toolEntry returns the agent tool the function callerKey runs from, or nil when no chain
// starts at one: an agent_tool finding is a dangerous call a model can trigger through a tool.
func (r *reachability) toolEntry(callerKey string) *sbom.AIEntryPoint {
	fn := r.graph.Functions[callerKey]
	if fn == nil {
		return nil
	}
	if mark, ok := r.tracer.EntryPoint(fn, nil); ok && agentToolFrameworks[mark.Framework] {
		return &sbom.AIEntryPoint{File: r.relative(fn.FilePath), Line: fn.StartLine, Kind: entryKind(string(mark.Kind), mark.Framework, mark.HTTP)}
	}
	trace := r.tracer.TraceBackCondensed(fn.ID, nil, 0, maxToolChains)
	for _, chain := range trace.Chains {
		if len(chain.Steps) == 0 || chain.RootKind != callgraph.RootKindFrameworkEntry {
			continue
		}
		head := chain.Steps[0]
		decl := r.graph.Functions[head.Function.String()]
		if decl == nil || !agentToolFrameworks[decl.EntryFramework] {
			continue
		}
		line := head.Line
		if decl.StartLine > 0 {
			line = decl.StartLine
		}
		return &sbom.AIEntryPoint{File: r.relative(head.FilePath), Line: line, Kind: entryKind(string(chain.RootKind), decl.EntryFramework, decl.EntryHTTP)}
	}
	return nil
}

// entryKind names an entry point by its framework, as flask_route or celery_entry: _route for
// an HTTP route's handler, _entry for another framework entry point. Without a framework it is
// reach's root kind (main, framework_entry).
func entryKind(rootKind, framework string, http bool) string {
	if framework == "" {
		return rootKind
	}
	name := strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToLower(framework))
	if http {
		return name + "_route"
	}
	return name + "_entry"
}

// moduleFunctionName is the function the call graph holds a file's top-level code in.
const moduleFunctionName = "<module>"

func (r *reachability) relative(path string) string {
	if rel, err := filepath.Rel(r.root, path); err == nil && filepath.IsAbs(path) {
		path = rel
	}
	return filepath.ToSlash(path)
}
