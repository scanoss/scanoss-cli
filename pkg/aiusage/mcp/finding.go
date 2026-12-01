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
	cwe         []any
}{
	StatusMalicious:  {"critical", "LLM03", []any{"CWE-506"}},
	StatusVulnerable: {"high", "LLM03", []any{"CWE-1395"}},
	StatusUnpinned:   {risk: "low"},
}

// Findings renders each server with its verdict as an ai_usage finding.
func Findings(servers []Server, verdicts []Verdict) []sbom.AIUsageFinding {
	out := make([]sbom.AIUsageFinding, 0, len(servers))
	for i, s := range servers {
		v := Verdict{Status: StatusUnknown}
		if i < len(verdicts) {
			v = verdicts[i]
		}
		server := map[string]any{"name": s.Name, "transport": s.Transport, "pinned": s.Pinned}
		for k, val := range map[string]string{"launcher": s.Launcher, "package": s.Package, "url": s.URL} {
			if val != "" {
				server[k] = val
			}
		}
		verdict := map[string]any{"status": v.Status, "source": VerdictSource}
		if len(v.IDs) > 0 {
			verdict["ids"] = v.IDs
		}
		ai := map[string]any{"type": Category, "mcp": server, "verdict": verdict, "risk": "info"}
		if r, ok := risks[v.Status]; ok {
			ai["risk"] = r.risk
			if r.owasp != "" {
				ai["owasp"], ai["cwe"] = r.owasp, r.cwe
			}
		}
		// A malicious package without a version may not be the version that runs.
		if v.Status == StatusMalicious && !s.Pinned {
			ai["risk"] = "high"
		}
		out = append(out, sbom.AIUsageFinding{
			RuleID:       RuleID,
			Category:     Category,
			Tier:         "open",
			File:         s.File,
			Line:         s.Line,
			Reachability: sbom.AINotApplicable,
			Metadata:     map[string]any{"ai": ai},
		})
	}
	return out
}
