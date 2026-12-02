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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/scanoss/scanoss.go/pkg/sbom"
)

// loadRuleMetadata reads the ai block of every rule in the card files under dir, by rule id.
// The matcher renders a non-string value (a cwe list, a boolean) as text; the rule's own value
// keeps its type.
func loadRuleMetadata(dir string) (map[string]map[string]any, error) {
	out := map[string]map[string]any{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".cards" {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var file struct {
			Rules map[string]map[string]any `yaml:"rules"`
		}
		if err := yaml.Unmarshal(data, &file); err != nil {
			return fmt.Errorf("aiusage: read %s: %w", path, err)
		}
		for id, rule := range file.Rules {
			if meta, ok := rule[MetadataKey].(map[string]any); ok {
				out[id] = meta
			}
		}
		return nil
	})
	return out, err
}

// typedMetadata returns filled with each value the rule declares as a non-string restored to
// the rule's typed value: only strings are templated, so the rule's value is the filled one.
func typedMetadata(filled, rule map[string]any) map[string]any {
	for k, v := range rule {
		if _, isString := v.(string); !isString {
			filled[k] = v
		}
	}
	return filled
}

// Model resolution values; a rule that reports a model leaves the field to resolveModel.
const (
	ModelLiteral    = "literal"
	ModelConstant   = "constant"
	ModelUnresolved = "unresolved"
)

// resolveModel sets model_resolution on a finding of a rule that reports a model and does not
// set it itself: literal when the call gave the model, else unresolved with a null model.
// The model is constant when the variable the rule's model reads ($MODEL) was bound to a
// constant's value: from_pretrained(MODEL_ID) with MODEL_ID = "x".
func resolveModel(filled, rule map[string]any, constants []string) {
	if _, ok := rule["model"]; !ok {
		return
	}
	if _, ok := rule["model_resolution"]; ok {
		return
	}
	if model, _ := filled["model"].(string); model != "" {
		filled["model_resolution"] = ModelLiteral
		if template, _ := rule["model"].(string); slices.Contains(constants, strings.TrimPrefix(template, "$")) {
			filled["model_resolution"] = ModelConstant
		}
		return
	}
	filled["model"] = nil
	filled["model_resolution"] = ModelUnresolved
}

// localRuleset reports a --rules-dir as crypto-finder reports local rules: its checksum hashes
// every card file, length-prefixed, in path order, so the same files give the same checksum.
func localRuleset(dir string) sbom.AIRuleset {
	info := sbom.AIRuleset{Source: sbom.AIRulesLocal}
	var paths []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Ext(path) == ".cards" {
			paths = append(paths, path)
		}
		return err
	})
	if err != nil || len(paths) == 0 {
		return info
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return info
		}
		_, _ = fmt.Fprintf(h, "%d:", len(data))
		_, _ = h.Write(data)
	}
	info.ChecksumSHA256 = hex.EncodeToString(h.Sum(nil))
	return info
}
