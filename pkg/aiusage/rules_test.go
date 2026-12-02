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
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestResolveModel: a rule that reports a model gets literal or unresolved from what the call
// gave, constant when it came from a constant; a rule without a model, or one that sets the
// resolution itself, is left alone.
func TestResolveModel(t *testing.T) {
	reporting := map[string]any{"model": "$MODEL", "model_expr": "$MODEL_EXPR"}
	for _, tc := range []struct {
		name         string
		filled, rule map[string]any
		constants    []string
		want         map[string]any
	}{
		{"literal", map[string]any{"model": "gpt-4o"}, reporting, nil,
			map[string]any{"model": "gpt-4o", "model_resolution": "literal"}},
		{"constant", map[string]any{"model": "gpt-4o"}, reporting, []string{"MODEL"},
			map[string]any{"model": "gpt-4o", "model_resolution": "constant"}},
		{"another variable from a constant", map[string]any{"model": "gpt-4o"}, reporting, []string{"PROVIDER"},
			map[string]any{"model": "gpt-4o", "model_resolution": "literal"}},
		{"expression", map[string]any{"model_expr": "os.environ[\"M\"]"}, reporting, nil,
			map[string]any{"model": nil, "model_expr": "os.environ[\"M\"]", "model_resolution": "unresolved"}},
		{"argument absent", map[string]any{}, reporting, nil,
			map[string]any{"model": nil, "model_resolution": "unresolved"}},
		{"no model in the rule", map[string]any{"api": "torch.load"}, map[string]any{"api": "torch.load"}, nil,
			map[string]any{"api": "torch.load"}},
		{"rule sets it", map[string]any{"model_resolution": "unresolved", "model_expr": "m"},
			map[string]any{"model_resolution": "unresolved", "model_expr": "$MODEL_EXPR", "model": "$MODEL"}, nil,
			map[string]any{"model_resolution": "unresolved", "model_expr": "m"}},
	} {
		resolveModel(tc.filled, tc.rule, tc.constants)
		if !reflect.DeepEqual(tc.filled, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, tc.filled, tc.want)
		}
	}
}

// A --rules-dir is reported local with a checksum of its card files only: the same files give
// the same checksum, and a changed card gives another.
func TestLocalRuleset(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, text string) {
		t.Helper()
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("python/a/rules.cards", "format: scanoss-cards/3\n")
	write("javascript/b/rules.cards", "format: scanoss-cards/3\nrules: {}\n")
	first := localRuleset(dir)
	if first.Source != "local" || len(first.ChecksumSHA256) != 64 || first.Name != "" || first.Lease != nil {
		t.Fatalf("got %+v", first)
	}
	write("python/a/rules.marks", "format: scanoss-marks/1\n")
	write("python/a/tests/a.test.py", "print(1)\n")
	if got := localRuleset(dir); got != first {
		t.Errorf("files that are not cards changed the checksum: %+v", got)
	}
	write("python/a/rules.cards", "format: scanoss-cards/3\nrules: {}\n")
	if got := localRuleset(dir); got.ChecksumSHA256 == first.ChecksumSHA256 {
		t.Error("a changed card kept the checksum")
	}
	if got := localRuleset(filepath.Join(dir, "none")); got.Source != "local" || got.ChecksumSHA256 != "" {
		t.Errorf("missing dir: got %+v", got)
	}
}
