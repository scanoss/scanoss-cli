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

package sbom

import (
	"regexp"
	"testing"
)

// A raw document converted to CycloneDX keeps its AI usage and project: the AIBOM is the one
// generated from the report directly.
func TestConvertKeepsAIUsage(t *testing.T) {
	usage := &AIUsage{Format: AIUsageFormat, Findings: []AIUsageFinding{
		aiFinding("ai.test.chat", "model_usage", "a.py", 3, AIDetails{Provider: "acme", Model: "m-1", Risk: "info"}),
		aiFinding("ai.test.exec", "prompt_flow", "e.py", 9, AIDetails{Risk: "critical", CWE: []string{"CWE-78"}}),
	}}
	doc := NewRawDocument(Inventory{}, RawMetadata{Project: "proj"})
	doc.AIUsage = usage
	raw, err := doc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	converted, err := Convert([]byte(raw), FormatCycloneDX)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := Generate(Inventory{}, FormatCycloneDX, WithProjectName("proj"), WithAIUsage(usage))
	if err != nil {
		t.Fatal(err)
	}
	volatile := regexp.MustCompile(`"(serialNumber|timestamp)": "[^"]*"`)
	if a, b := volatile.ReplaceAllString(converted, ""), volatile.ReplaceAllString(direct, ""); a != b {
		t.Fatalf("converted:\n%s\ndirect:\n%s", a, b)
	}
	parsed, err := Parse([]byte(raw))
	if err != nil || parsed.Format != InputRaw || parsed.Project != "proj" || len(parsed.AIUsage.Findings) != 2 {
		t.Fatalf("parsed %+v, %v", parsed, err)
	}
}
