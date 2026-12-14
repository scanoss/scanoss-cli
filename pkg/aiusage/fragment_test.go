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
	"reflect"
	"testing"

	"github.com/scanoss/reach/graphfrag"
)

// Compacting then expanding gives back the internal edges between known functions.
func TestCompactInternalEdgesRoundTrips(t *testing.T) {
	edges := []graphfrag.GraphFragmentEdge{
		{CallerKey: "app.run", CalleeKey: "app.ask", Line: 9, Resolution: "direct", MethodName: "ask", Arity: 1, StartCol: 15, EndCol: 20},
		{CallerKey: "app.ask", CalleeKey: "app.run", Line: 6, Resolution: "direct", ReceiverVar: "self", AssignedVar: "r", ChainID: "c1",
			DeclaredType: "app.Client", ResolvedReceiverType: "app.Client", EndLine: 7},
	}
	export := graphfrag.GraphFragmentExport{
		Functions:     []graphfrag.GraphFragmentFunction{{Key: "app.ask"}, {Key: "app.run"}},
		InternalEdges: append(append([]graphfrag.GraphFragmentEdge{}, edges...), graphfrag.GraphFragmentEdge{CallerKey: "app.run", CalleeKey: "gone"}),
	}
	compactInternalEdges(&export)
	if export.InternalEdges != nil || len(export.CompactInternalEdges) != 2 || export.InternalEdgeStrings[0] != "" {
		t.Fatalf("compact form = %+v, %q", export.CompactInternalEdges, export.InternalEdgeStrings)
	}
	export.ExpandInternalEdges()
	if !reflect.DeepEqual(export.InternalEdges, edges) {
		t.Fatalf("expanded = %+v, want %+v", export.InternalEdges, edges)
	}
}
