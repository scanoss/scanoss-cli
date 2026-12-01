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
)

// TestResolveModel: a rule that reports a model gets literal or unresolved from what the call
// gave; a rule without a model, or one that sets the resolution itself, is left alone.
func TestResolveModel(t *testing.T) {
	reporting := map[string]any{"model": "$MODEL", "model_expr": "$MODEL_EXPR"}
	for _, tc := range []struct {
		name         string
		filled, rule map[string]any
		want         map[string]any
	}{
		{"literal", map[string]any{"model": "gpt-4o"}, reporting,
			map[string]any{"model": "gpt-4o", "model_resolution": "literal"}},
		{"expression", map[string]any{"model_expr": "os.environ[\"M\"]"}, reporting,
			map[string]any{"model": nil, "model_expr": "os.environ[\"M\"]", "model_resolution": "unresolved"}},
		{"argument absent", map[string]any{}, reporting,
			map[string]any{"model": nil, "model_resolution": "unresolved"}},
		{"no model in the rule", map[string]any{"api": "torch.load"}, map[string]any{"api": "torch.load"},
			map[string]any{"api": "torch.load"}},
		{"rule sets it", map[string]any{"model_resolution": "unresolved", "model_expr": "m"},
			map[string]any{"model_resolution": "unresolved", "model_expr": "$MODEL_EXPR", "model": "$MODEL"},
			map[string]any{"model_resolution": "unresolved", "model_expr": "m"}},
	} {
		resolveModel(tc.filled, tc.rule)
		if !reflect.DeepEqual(tc.filled, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, tc.filled, tc.want)
		}
	}
}
