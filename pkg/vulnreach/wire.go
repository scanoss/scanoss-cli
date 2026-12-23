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

	"github.com/scanoss/reach/fragbuild"
	gf "github.com/scanoss/reach/graphfrag"
)

// wireCallSites returns doc as the API needs it: what the engine reads of an application's
// fragment and nothing else, each repeated value written once. The engine reads the calls into
// dependencies, the functions that make them, the type hierarchy and, to tell the code nothing
// runs, which functions call which. The rest of a fragment (return provenance, constants, call
// anchors, the source lines of every call) is most of its size: a project of 40,000 calls went
// from 177 MB to 40.
//
// What the engine rebuilds from the result (appreach.ApplicationFragment, graphfrag.LiveFunctions)
// is what it rebuilds from doc: TestWireCallSitesKeepsWhatTheEngineReads compares them.
func wireCallSites(doc *gf.GraphFragmentExport) (*gf.GraphFragmentExport, error) {
	if doc == nil {
		return nil, nil
	}
	// A document that already leaves repeated values out is written back in full first.
	doc.RestoreElided()
	wire := &gf.GraphFragmentExport{
		SchemaVersion:    doc.SchemaVersion,
		ScanMetadata:     doc.ScanMetadata,
		Supertypes:       doc.Supertypes,
		Exports:          doc.Exports,
		ServiceProviders: doc.ServiceProviders,
	}
	callers := make(map[string]bool, len(doc.ExternalCalls))
	for i := range doc.ExternalCalls {
		callers[doc.ExternalCalls[i].CallerKey] = true
	}
	wire.Imports = wireImports(doc)
	wire.Functions = wireFunctions(doc, callers, wire.Imports, &wire.ScanMetadata)
	wire.CompactInternalEdges, wire.InternalEdges = wireEdges(doc)
	var err error
	if wire.ExternalCalls, err = wireExternalCalls(doc, &wire.ScanMetadata); err != nil {
		return nil, err
	}
	wire.ScanMetadata.CryptoOps, wire.ScanMetadata.SupportingCalls, wire.ScanMetadata.CryptoEntryPoints = 0, 0, 0
	wire.ScanMetadata.RebindLines = false
	return wire, nil
}

// wireFunctions keeps a caller whole, but for what no reader of an application's fragment
// uses, and of any other function its identity and what liveness reads. A Go file's first
// function keeps its file too: it names the package of the file's imports.
func wireFunctions(src *gf.GraphFragmentExport, callers map[string]bool, imports map[string][]gf.GraphFragmentImport, meta *gf.GraphFragmentScanMetadata) []gf.GraphFragmentFunction {
	fns := append([]gf.GraphFragmentFunction{}, src.Functions...)
	meta.DerivedFunctionNames = gf.ElideFunctionNames(fns)
	files := map[string]bool{}
	for i := range fns {
		fn := &fns[i]
		if callers[fn.Key] {
			files[fn.FilePath] = true
			fn.ParameterNames, fn.WrittenParameters, fn.ReturnSources = nil, nil, nil
			if !meta.DerivedFunctionNames {
				fn.Package, fn.Name = "", ""
			}
			continue
		}
		bare := gf.GraphFragmentFunction{Key: fn.Key, Type: fn.Type, EntryKind: fn.EntryKind, DeadIfUncalled: fn.DeadIfUncalled}
		if len(imports) > 0 && !files[fn.FilePath] {
			files[fn.FilePath] = true
			bare.FilePath = fn.FilePath
		}
		*fn = bare
	}
	return fns
}

// wireImports keeps, for Go, the packages each file imports: the engine follows them to the
// init functions a build runs. No other ecosystem this request serves is read by its imports.
func wireImports(src *gf.GraphFragmentExport) map[string][]gf.GraphFragmentImport {
	if src.ScanMetadata.Ecosystem != fragbuild.EcosystemGo || src.Imports == nil {
		return nil
	}
	out := make(map[string][]gf.GraphFragmentImport, len(src.Imports))
	for file, specs := range src.Imports {
		kept := make([]gf.GraphFragmentImport, 0, len(specs))
		for _, spec := range specs {
			if spec.Module != "" {
				kept = append(kept, gf.GraphFragmentImport{Module: spec.Module})
			}
		}
		out[file] = kept
	}
	return out
}

// wireEdges returns which function calls which, once each: as pairs of positions in the
// functions, or by key when an edge names a function the document does not list.
func wireEdges(src *gf.GraphFragmentExport) ([]gf.GraphFragmentCompactEdge, []gf.GraphFragmentEdge) {
	index := make(map[string]int, len(src.Functions))
	for i := range src.Functions {
		if _, ok := index[src.Functions[i].Key]; !ok {
			index[src.Functions[i].Key] = i
		}
	}
	var pairs [][2]string
	seen := map[[2]string]bool{}
	listed := true
	add := func(caller, callee string) {
		pair := [2]string{caller, callee}
		if seen[pair] {
			return
		}
		seen[pair] = true
		pairs = append(pairs, pair)
		_, a := index[caller]
		_, b := index[callee]
		listed = listed && a && b
	}
	// The engine reads the compact edges when a document has both forms.
	if len(src.CompactInternalEdges) > 0 {
		key := func(i int) string {
			if i < 0 || i >= len(src.Functions) {
				return ""
			}
			return src.Functions[i].Key
		}
		for i := range src.CompactInternalEdges {
			add(key(src.CompactInternalEdges[i].Caller), key(src.CompactInternalEdges[i].Callee))
		}
	} else {
		for i := range src.InternalEdges {
			add(src.InternalEdges[i].CallerKey, src.InternalEdges[i].CalleeKey)
		}
	}
	if !listed {
		edges := make([]gf.GraphFragmentEdge, len(pairs))
		for i, p := range pairs {
			edges[i] = gf.GraphFragmentEdge{CallerKey: p[0], CalleeKey: p[1]}
		}
		return nil, edges
	}
	compact := make([]gf.GraphFragmentCompactEdge, len(pairs))
	for i, p := range pairs {
		compact[i] = gf.GraphFragmentCompactEdge{Caller: index[p[0]], Callee: index[p[1]]}
	}
	return compact, nil
}

// wireExternalCalls keeps every call, its entry call written once per call site and without
// the file of its own function.
func wireExternalCalls(src *gf.GraphFragmentExport, meta *gf.GraphFragmentScanMetadata) ([]gf.GraphFragmentExternal, error) {
	fileOf := make(map[string]string, len(src.Functions))
	for i := range src.Functions {
		fileOf[src.Functions[i].Key] = src.Functions[i].FilePath
	}
	calls := append([]gf.GraphFragmentExternal{}, src.ExternalCalls...)
	sharer := gf.NewEntryCallSharer()
	for i := range calls {
		call := &calls[i]
		call.ReceiverAlias, call.TargetFunctionName, call.EndLine = "", "", 0
		var encoded []byte
		if call.EntryCall != nil {
			entry, err := cloneCallSite(call.EntryCall)
			if err != nil {
				return nil, err
			}
			gf.ElideCallSiteFiles(entry, fileOf[call.CallerKey])
			if encoded, err = json.Marshal(entry); err != nil {
				return nil, err
			}
			call.EntryCall = entry
		}
		switch shared := sharer.Share(call.CallerKey, call.Line, call.StartCol, call.EndCol, call.Arity, encoded); {
		case shared == nil:
			call.EntryCall = nil
		case encoded == nil:
			call.EntryCall = &gf.GraphFragmentCallSite{}
		}
	}
	meta.ImplicitSourceFiles, meta.SharedEntryCalls = true, true
	return calls, nil
}

// cloneCallSite copies call through its encoding, which is all of it that is ever sent.
func cloneCallSite(call *gf.GraphFragmentCallSite) (*gf.GraphFragmentCallSite, error) {
	raw, err := json.Marshal(call)
	if err != nil {
		return nil, err
	}
	out := &gf.GraphFragmentCallSite{}
	return out, json.Unmarshal(raw, out)
}
