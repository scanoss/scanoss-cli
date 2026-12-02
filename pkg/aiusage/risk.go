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
	"fmt"
	"strings"

	"github.com/scanoss/scanoss.go/pkg/sbom"
)

// Risk is a finding's risk level, ordered from RiskInfo to RiskCritical.
type Risk int

const (
	RiskInfo Risk = iota
	RiskLow
	RiskMedium
	RiskHigh
	RiskCritical
)

var riskNames = map[string]Risk{"info": RiskInfo, "low": RiskLow, "medium": RiskMedium, "high": RiskHigh, "critical": RiskCritical}

// ParseRisk reads a risk name: info, low, medium, high or critical, in any case.
func ParseRisk(s string) (Risk, error) {
	if r, ok := riskNames[strings.ToLower(strings.TrimSpace(s))]; ok {
		return r, nil
	}
	return 0, fmt.Errorf("aiusage: unknown risk %q (want critical, high, medium, low or info)", s)
}

// CountAtOrAbove counts the findings whose risk is at least threshold.
func CountAtOrAbove(report *sbom.AIUsage, threshold Risk) int {
	n := 0
	for _, f := range report.Findings {
		meta, _ := f.Metadata[MetadataKey].(map[string]any)
		name, _ := meta["risk"].(string)
		if r, err := ParseRisk(name); err == nil && r >= threshold {
			n++
		}
	}
	return n
}
