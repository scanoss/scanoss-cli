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

import "github.com/scanoss/reach/graphfrag"

// compactInternalEdges rewrites e's internal edges in the compact form (graph-fragment-1.7), the
// only one the card matcher reads. String index 0 is the empty string.
func compactInternalEdges(e *graphfrag.GraphFragmentExport) {
	if len(e.InternalEdges) == 0 {
		return
	}
	keys := make(map[string]int, len(e.Functions))
	for i := range e.Functions {
		keys[e.Functions[i].Key] = i
	}
	strs := []string{""}
	index := map[string]int{"": 0}
	at := func(s string) int {
		if i, ok := index[s]; ok {
			return i
		}
		index[s] = len(strs)
		strs = append(strs, s)
		return index[s]
	}
	compact := make([]graphfrag.GraphFragmentCompactEdge, 0, len(e.InternalEdges))
	for i := range e.InternalEdges {
		edge := &e.InternalEdges[i]
		caller, okCaller := keys[edge.CallerKey]
		callee, okCallee := keys[edge.CalleeKey]
		if !okCaller || !okCallee {
			continue
		}
		compact = append(compact, graphfrag.GraphFragmentCompactEdge{
			Caller: caller, Callee: callee, Line: edge.Line,
			Resolution: at(edge.Resolution), DeclaredType: at(edge.DeclaredType), MethodName: at(edge.MethodName),
			Arity: edge.Arity, ReceiverVar: at(edge.ReceiverVar), AssignedVar: at(edge.AssignedVar), ChainID: at(edge.ChainID),
			StartCol: edge.StartCol, EndCol: edge.EndCol, ResolvedReceiverType: at(edge.ResolvedReceiverType),
			EndLine: edge.EndLine, EntryCall: edge.EntryCall,
		})
	}
	e.CompactInternalEdges, e.InternalEdgeStrings, e.InternalEdges = compact, strs, nil
}
