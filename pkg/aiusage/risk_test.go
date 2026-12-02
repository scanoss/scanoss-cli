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
	"context"
	"strings"
	"testing"

	"github.com/scanoss/scanoss.go/pkg/sbom"
)

func TestCountAtOrAbove(t *testing.T) {
	risk := func(r string) sbom.AIUsageFinding {
		return sbom.AIUsageFinding{Metadata: map[string]any{"ai": map[string]any{"risk": r}}}
	}
	report := &sbom.AIUsage{Findings: []sbom.AIUsageFinding{risk("info"), risk("medium"), risk("high"), risk("critical"), {}}}
	for level, want := range map[string]int{"low": 3, "medium": 3, "high": 2, "critical": 1} {
		threshold, err := ParseRisk(level)
		if err != nil {
			t.Fatal(err)
		}
		if got := CountAtOrAbove(report, threshold); got != want {
			t.Errorf("at or above %s: %d findings, want %d", level, got, want)
		}
	}
}

func TestParseRisk(t *testing.T) {
	if r, err := ParseRisk("High"); err != nil || r != RiskHigh {
		t.Errorf("ParseRisk(High) = %v, %v", r, err)
	}
	if _, err := ParseRisk("severe"); err == nil {
		t.Error("ParseRisk(severe) accepted")
	}
}

// Render writes the raw document and the AIBOM the ai-usage command writes, and nothing else.
func TestRender(t *testing.T) {
	report, err := Scan(context.Background(), "testdata/project", Options{RulesDir: "testdata/rules"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Render(report, FormatRaw, "project")
	if err != nil || !strings.Contains(raw, `"ai_usage"`) || !strings.Contains(raw, `"project": "project"`) {
		t.Errorf("raw: %v\n%s", err, raw)
	}
	cdx, err := Render(report, FormatCycloneDX, "project")
	if err != nil || !strings.Contains(cdx, `"bomFormat": "CycloneDX"`) {
		t.Errorf("cyclonedx: %v\n%s", err, cdx)
	}
	if _, err := Render(report, "spdx", "project"); err == nil {
		t.Error("spdx accepted")
	}
}
