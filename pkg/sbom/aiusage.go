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
	"encoding/json"
	"time"
)

// AIUsageFormat identifies the ai_usage section's shape.
const AIUsageFormat = "scanoss-ai-usage/1"

// AIUsage is the ai_usage section of a raw document: the AI usage a scan found in source code.
type AIUsage struct {
	Format string `json:"format"`
	// Rules are the rulesets the findings come from.
	Rules []AIRuleset `json:"rules"`
	// Reachability is "enabled" when each finding carries a call-graph verdict, else "disabled".
	Reachability string           `json:"reachability"`
	Summary      AIUsageSummary   `json:"summary"`
	Findings     []AIUsageFinding `json:"findings"`
}

// AIRuleset names one ruleset a scan ran, as crypto-finder reports it: one the API served
// (source "remote", with its name, version and lease) or a --rules-dir ("local").
type AIRuleset struct {
	Source  string `json:"source"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	// ChecksumSHA256 is the release payload's hash for a remote ruleset, the same for every
	// tenant, and a hash of the rule files for a local one.
	ChecksumSHA256 string          `json:"checksum_sha256,omitempty"`
	Lease          *AIRulesetLease `json:"lease,omitempty"`
	// SkippedCards counts the cards this version could not read and left out, as crypto-finder
	// reports them: their rules were not looked for. Absent when none.
	SkippedCards int `json:"skipped_cards,omitempty"`
}

// AIRulesetLease is the signed lease a remote ruleset was served with. It names neither the
// key's owner nor the tenant.
type AIRulesetLease struct {
	ExpiresAt    time.Time `json:"expires_at"`
	SigningKeyID string    `json:"signing_key_id"`
}

// Ruleset sources.
const (
	AIRulesRemote = "remote"
	AIRulesLocal  = "local"
)

// AIUsageSummary counts the findings by category and by risk.
type AIUsageSummary struct {
	Findings   int            `json:"findings"`
	ByCategory map[string]int `json:"by_category"`
	ByRisk     map[string]int `json:"by_risk"`
}

// AIUsageFinding is one rule reported at one line. Metadata holds the rule's ai block, filled
// from the matched call.
type AIUsageFinding struct {
	RuleID        string        `json:"rule_id"`
	Category      string        `json:"category"`
	Tier          string        `json:"tier"`
	File          string        `json:"file"`
	Line          int           `json:"line"`
	Reachability  string        `json:"reachability"`
	EntryPoint    *AIEntryPoint `json:"entry_point,omitempty"`
	FlowTruncated bool          `json:"flow_truncated,omitempty"`
	Flow          []AIFlowStep  `json:"flow,omitempty"`
	Metadata      AIMetadata    `json:"metadata"`
}

// AIFlowStep is one place a cross-file flow passes, source to sink, and the function it is in.
type AIFlowStep struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Kind     string `json:"kind"`
	Function string `json:"function,omitempty"`
}

// AIMetadata is a finding's metadata: the ai block.
type AIMetadata struct {
	AI AIDetails `json:"ai"`
}

// AIDetails is what a finding reports: the provider and model of a call, its risk, or an MCP
// server and its verdict. Keys a rule adds that this version does not know are kept in Extra.
type AIDetails struct {
	Type            string
	Provider        string
	API             string
	Model           string
	ModelExpr       string
	ModelResolution string
	Risk            string
	OWASP           string
	CWE             []string
	MCP             *AIMCPServer
	Verdict         *AIMCPVerdict
	Extra           map[string]any
}

// AIMCPServer is an MCP server a client config launches or connects to.
type AIMCPServer struct {
	Launcher string `json:"launcher,omitempty"`
	// Name is the name the config or the code gives the server, empty when it gives none.
	Name      string `json:"name,omitempty"`
	Package   string `json:"package,omitempty"`
	Pinned    bool   `json:"pinned"`
	Transport string `json:"transport,omitempty"`
	URL       string `json:"url,omitempty"`
	// Placeholder marks an endpoint on a reserved domain.
	Placeholder bool `json:"placeholder,omitempty"`
}

// AIMCPVerdict is the vulnerabilities API's verdict on the package an MCP server launches.
type AIMCPVerdict struct {
	IDs    []string `json:"ids,omitempty"`
	Source string   `json:"source"`
	Status string   `json:"status"`
}

// MarshalJSON writes the ai block with its keys sorted, Extra's among them, and empty ones left out.
func (d AIDetails) MarshalJSON() ([]byte, error) {
	out := make(map[string]any, len(d.Extra)+11)
	for k, v := range d.Extra {
		out[k] = v
	}
	for k, v := range map[string]string{"type": d.Type, "provider": d.Provider, "api": d.API, "model": d.Model,
		"model_expr": d.ModelExpr, "model_resolution": d.ModelResolution, "risk": d.Risk, "owasp": d.OWASP} {
		if v != "" {
			out[k] = v
		}
	}
	if len(d.CWE) > 0 {
		out["cwe"] = d.CWE
	}
	if d.MCP != nil {
		out["mcp"] = d.MCP
	}
	if d.Verdict != nil {
		out["verdict"] = d.Verdict
	}
	return json.Marshal(out)
}

// UnmarshalJSON reads an ai block, keeping the keys it does not know in Extra. A single cwe is
// read as a list of one.
func (d *AIDetails) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*d = AIDetails{}
	take := func(key string, into any) error {
		v, ok := raw[key]
		if !ok {
			return nil
		}
		delete(raw, key)
		if string(v) == "null" {
			return nil
		}
		return json.Unmarshal(v, into)
	}
	for key, into := range map[string]*string{"type": &d.Type, "provider": &d.Provider, "api": &d.API, "model": &d.Model,
		"model_expr": &d.ModelExpr, "model_resolution": &d.ModelResolution, "risk": &d.Risk, "owasp": &d.OWASP} {
		if err := take(key, into); err != nil {
			return err
		}
	}
	if v, ok := raw["cwe"]; ok {
		var one string
		if json.Unmarshal(v, &one) == nil {
			d.CWE = []string{one}
			delete(raw, "cwe")
		} else if err := take("cwe", &d.CWE); err != nil {
			return err
		}
	}
	if err := take("mcp", &d.MCP); err != nil {
		return err
	}
	if err := take("verdict", &d.Verdict); err != nil {
		return err
	}
	for k, v := range raw {
		var val any
		if err := json.Unmarshal(v, &val); err != nil {
			return err
		}
		if d.Extra == nil {
			d.Extra = map[string]any{}
		}
		d.Extra[k] = val
	}
	return nil
}

// AIEntryPoint is where a reachable finding's call chain starts.
type AIEntryPoint struct {
	File  string `json:"file"`
	Line  int    `json:"line"`
	Kind  string `json:"kind"`
	Route string `json:"route,omitempty"`
}

// Reachability verdicts of an AI usage finding.
const (
	AIReachable     = "reachable"
	AIUnreachable   = "unreachable"
	AIUnknown       = "unknown"
	AINotApplicable = "not_applicable"
)
