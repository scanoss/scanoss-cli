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

package mcp

import (
	"github.com/scanoss/scanoss.go/pkg/sbom"
)

// Rule and category of an MCP server finding.
const (
	RuleID   = "ai.mcp.server-config"
	Category = "mcp_server"
)

// risks maps a verdict to the finding's risk, OWASP LLM Top 10 entry and CWEs; a status it does
// not list is info.
var risks = map[string]struct {
	risk, owasp string
	cwe         []string
}{
	StatusMalicious:  {"critical", "LLM03", []string{"CWE-506"}},
	StatusVulnerable: {"high", "LLM03", []string{"CWE-1395"}},
	StatusUnpinned:   {risk: "low"},
}

// Apply records server s and its verdict v on an ai block, raising its risk to the verdict's.
func Apply(ai *sbom.AIDetails, s Server, v Verdict) {
	Describe(ai, s)
	ai.Verdict = &sbom.AIMCPVerdict{Status: v.Status, Source: VerdictSource, IDs: v.IDs}
	if r, ok := risks[v.Status]; ok {
		ai.Risk = r.risk
		if r.owasp != "" {
			ai.OWASP, ai.CWE = r.owasp, r.cwe
		}
	}
	// A malicious package without a version may not be the version that runs.
	if v.Status == StatusMalicious && !s.Pinned {
		ai.Risk = "high"
	}
}

// Describe records server s on an ai block, with no verdict.
func Describe(ai *sbom.AIDetails, s Server) {
	ai.MCP = &sbom.AIMCPServer{Name: s.Name, Transport: s.Transport, Launcher: s.Launcher, Package: s.Package, URL: s.URL, Pinned: s.Pinned, Placeholder: s.Placeholder}
}

// Findings renders each server with its verdict as an ai_usage finding.
func Findings(servers []Server, verdicts []Verdict) []sbom.AIUsageFinding {
	out := make([]sbom.AIUsageFinding, 0, len(servers))
	for i, s := range servers {
		v := Verdict{Status: StatusUnknown}
		if i < len(verdicts) {
			v = verdicts[i]
		}
		ai := sbom.AIDetails{Type: Category, Risk: "info"}
		Apply(&ai, s, v)
		out = append(out, sbom.AIUsageFinding{
			RuleID:       RuleID,
			Category:     Category,
			Tier:         "open",
			File:         s.File,
			Line:         s.Line,
			Reachability: sbom.AINotApplicable,
			Metadata:     sbom.AIMetadata{AI: ai},
		})
	}
	return out
}
