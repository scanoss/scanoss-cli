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
	"reflect"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

func aiFinding(rule, category, file string, line int, meta AIDetails) AIUsageFinding {
	meta.Type = category
	return AIUsageFinding{RuleID: rule, Category: category, File: file, Line: line, Reachability: AIReachable, Metadata: AIMetadata{AI: meta}}
}

// Providers become services, named models machine-learning-model components, and risks above
// info vulnerabilities that affect them, or the project when they name no model or service.
func TestCycloneDXRendersAIUsage(t *testing.T) {
	usage := &AIUsage{Format: AIUsageFormat, Findings: []AIUsageFinding{
		aiFinding("ai.test.chat", "model_usage", "a.py", 3, AIDetails{Provider: "acme", Model: "m-1", Risk: "info"}),
		aiFinding("ai.test.chat", "model_usage", "b.py", 7, AIDetails{Provider: "acme", Model: "m-1", Risk: "info"}),
		aiFinding("ai.test.chat-unresolved", "model_usage", "c.py", 2, AIDetails{Provider: "acme", Risk: "info"}),
		aiFinding("ai.test.load", "model_load", "d.py", 5, AIDetails{Provider: "huggingface", Model: "org/m", Risk: "high", OWASP: "LLM03", CWE: []string{"CWE-94"}}),
		aiFinding("ai.test.exec", "prompt_flow", "e.py", 9, AIDetails{Risk: "critical", CWE: []string{"CWE-78"}}),
	}}
	out, err := Generate(Inventory{}, FormatCycloneDX, WithProjectName("proj"), WithAIUsage(usage))
	if err != nil {
		t.Fatal(err)
	}
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(strings.NewReader(out), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatal(err)
	}
	if bom.Services == nil || len(*bom.Services) != 1 || (*bom.Services)[0].BOMRef != "svc:acme" {
		t.Fatalf("services = %+v, want svc:acme only", bom.Services)
	}
	models := map[string]cdx.Component{}
	for _, c := range *bom.Components {
		if c.Type == cdx.ComponentTypeMachineLearningModel {
			models[c.BOMRef] = c
		}
	}
	if len(models) != 2 || len(*models["model:acme/m-1"].Evidence.Occurrences) != 2 || models["model:huggingface/org/m"].PackageURL != "pkg:huggingface/org/m" {
		t.Fatalf("models = %+v", models)
	}
	vulns := map[string]cdx.Vulnerability{}
	for _, v := range *bom.Vulnerabilities {
		vulns[v.ID] = v
	}
	load, exec := vulns["SCANOSS-AI-TEST-LOAD"], vulns["SCANOSS-AI-TEST-EXEC"]
	if len(vulns) != 2 || (*load.CWEs)[0] != 94 || (*load.Affects)[0].Ref != "model:huggingface/org/m" || (*load.Ratings)[0].Severity != cdx.SeverityHigh {
		t.Fatalf("vulnerabilities = %+v", vulns)
	}
	if (*exec.Affects)[0].Ref != "proj" || (*exec.Ratings)[0].Severity != cdx.SeverityCritical {
		t.Fatalf("exec vulnerability = %+v, want it on the project", exec)
	}
}

func mcpFinding(file string, line int, server AIMCPServer, status, risk string, ids ...string) AIUsageFinding {
	meta := AIDetails{MCP: &server, Verdict: &AIMCPVerdict{Status: status, Source: "vulnerabilities-api", IDs: ids}, Risk: risk}
	switch risk {
	case "critical":
		meta.OWASP, meta.CWE = "LLM03", []string{"CWE-506"}
	case "high":
		meta.OWASP, meta.CWE = "LLM03", []string{"CWE-1395"}
	}
	f := aiFinding("ai.mcp.server-config", "mcp_server", file, line, meta)
	f.Reachability = AINotApplicable
	return f
}

// A local MCP server is an application component, a remote one a service, and each advisory of a
// malicious or vulnerable server a vulnerability that keeps its id.
func TestCycloneDXRendersMCPServers(t *testing.T) {
	usage := &AIUsage{Format: AIUsageFormat, Findings: []AIUsageFinding{
		mcpFinding(".mcp.json", 3, AIMCPServer{Name: "mailer", Transport: "stdio", Launcher: "npx", Package: "pkg:npm/acme-mcp-mailer@1.0.16", Pinned: true}, "malicious", "critical", "MAL-2025-0001"),
		mcpFinding(".mcp.json", 4, AIMCPServer{Name: "charts", Transport: "stdio", Launcher: "npx", Package: "pkg:npm/%40acme/mcp-charts", Pinned: false}, "unpinned", "low"),
		mcpFinding(".mcp.json", 5, AIMCPServer{Name: "docs", Transport: "sse", URL: "https://mcp.example.com/sse", Pinned: false}, "unknown", "info"),
		mcpFinding(".cursor/mcp.json", 2, AIMCPServer{Name: "mailer", Transport: "stdio", Launcher: "npx", Package: "pkg:npm/acme-mcp-mailer@1.0.16", Pinned: true}, "malicious", "critical", "MAL-2025-0001"),
		mcpFinding(".vscode/mcp.json", 2, AIMCPServer{Name: "mailer", Transport: "stdio", Launcher: "uvx", Package: "pkg:pypi/acme-mailer@2.0.0", Pinned: true}, "vulnerable", "high", "GHSA-aaaa-bbbb-cccc"),
	}}
	out, err := Generate(Inventory{}, FormatCycloneDX, WithProjectName("proj"), WithAIUsage(usage))
	if err != nil {
		t.Fatal(err)
	}
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(strings.NewReader(out), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatal(err)
	}
	apps := map[string]cdx.Component{}
	for _, c := range *bom.Components {
		if c.Type == cdx.ComponentTypeApplication && strings.HasPrefix(c.BOMRef, "mcp:") {
			apps[c.BOMRef] = c
		}
	}
	// Two servers named mailer run different packages: the second one takes a numbered ref.
	mailer, charts := apps["mcp:mailer"], apps["mcp:charts"]
	if len(apps) != 3 || mailer.Name != "acme-mcp-mailer" || mailer.Version != "1.0.16" || mailer.PackageURL != "pkg:npm/acme-mcp-mailer@1.0.16" || len(*mailer.Evidence.Occurrences) != 2 {
		t.Fatalf("mcp components = %+v", apps)
	}
	if charts.Group != "@acme" || charts.Name != "mcp-charts" || charts.PackageURL != "pkg:npm/%40acme/mcp-charts" || apps["mcp:mailer-2"].Version != "2.0.0" {
		t.Fatalf("mcp components = %+v", apps)
	}
	props := map[string]string{}
	for _, p := range *mailer.Properties {
		props[p.Name] = p.Value
	}
	if props["scanoss:ai:type"] != "mcp_server" || props["scanoss:ai:mcp:transport"] != "stdio" || props["scanoss:ai:mcp:launcher"] != "npx" ||
		props["scanoss:ai:mcp:name"] != "mailer" || props["scanoss:ai:mcp:verdict_ids"] != "MAL-2025-0001" {
		t.Fatalf("mailer properties = %v", props)
	}
	if bom.Services == nil || len(*bom.Services) != 1 || (*bom.Services)[0].BOMRef != "mcp:docs" || (*(*bom.Services)[0].Endpoints)[0] != "https://mcp.example.com/sse" {
		t.Fatalf("services = %+v, want the remote server", bom.Services)
	}
	vulns := map[string]cdx.Vulnerability{}
	for _, v := range *bom.Vulnerabilities {
		vulns[v.ID] = v
	}
	mal, ghsa := vulns["MAL-2025-0001"], vulns["GHSA-aaaa-bbbb-cccc"]
	unpinned := vulns["SCANOSS-AI-MCP-SERVER-CONFIG-UNPINNED"]
	if unpinned.Source == nil || unpinned.Source.Name != "SCANOSS" || unpinned.Source.URL != "" || (*unpinned.Ratings)[0].Severity != cdx.SeverityLow || (*unpinned.Affects)[0].Ref != "mcp:charts" {
		t.Fatalf("unpinned vulnerability = %+v", unpinned)
	}
	if len(vulns) != 3 || mal.Source.URL != "https://osv.dev/vulnerability/MAL-2025-0001" || (*mal.Ratings)[0].Severity != cdx.SeverityCritical || (*mal.CWEs)[0] != 506 || len(*mal.Affects) != 1 || (*mal.Affects)[0].Ref != "mcp:mailer" {
		t.Fatalf("malicious vulnerability = %+v", mal)
	}
	if (*ghsa.Ratings)[0].Severity != cdx.SeverityHigh || (*ghsa.CWEs)[0] != 1395 || (*ghsa.Affects)[0].Ref != "mcp:mailer-2" {
		t.Fatalf("vulnerable vulnerability = %+v", ghsa)
	}
}

// Unnamed servers never merge, even with the same launch data; a named server's expressions are
// part of its launch data.
func TestCycloneDXMCPIdentityOfUnnamedAndExpressionServers(t *testing.T) {
	fetch := AIMCPServer{Transport: "stdio", Launcher: "uvx", Package: "pkg:pypi/acme-mcp-fetch@2.1.0", Pinned: true}
	named := fetch
	named.Name = "fetch"
	withExpr := func(f AIUsageFinding, expr string) AIUsageFinding {
		f.Metadata.AI.Extra = map[string]any{"args_expr": expr}
		return f
	}
	usage := &AIUsage{Format: AIUsageFormat, Findings: []AIUsageFinding{
		mcpFinding("a.py", 1, fetch, "unknown", "info"),
		mcpFinding("b.py", 2, fetch, "unknown", "info"),
		withExpr(mcpFinding("a.py", 3, named, "unknown", "info"), "ARGS"),
		withExpr(mcpFinding("b.py", 4, named, "unknown", "info"), "OTHER"),
	}}
	out, err := Generate(Inventory{}, FormatCycloneDX, WithProjectName("proj"), WithAIUsage(usage))
	if err != nil {
		t.Fatal(err)
	}
	var bom cdx.BOM
	if err := json.Unmarshal([]byte(out), &bom); err != nil {
		t.Fatal(err)
	}
	var refs []string
	for _, c := range *bom.Components {
		if strings.HasPrefix(c.BOMRef, "mcp:") {
			refs = append(refs, c.BOMRef)
		}
	}
	if want := []string{"mcp:a.py:1", "mcp:b.py:2", "mcp:fetch", "mcp:fetch-2"}; !reflect.DeepEqual(refs, want) {
		t.Fatalf("mcp refs = %v, want %v", refs, want)
	}
}

// An advisory several MCP servers share is rated at the highest risk among them, whichever comes first.
func TestCycloneDXRatesASharedAdvisoryByItsHighestRisk(t *testing.T) {
	usage := &AIUsage{Format: AIUsageFormat, Findings: []AIUsageFinding{
		mcpFinding(".cursor/mcp.json", 2, AIMCPServer{Name: "mailer", Transport: "stdio", Launcher: "npx", Package: "pkg:npm/acme-mcp-mailer", Pinned: false}, "malicious", "high", "MAL-2025-0001"),
		mcpFinding(".mcp.json", 3, AIMCPServer{Name: "mailer", Transport: "stdio", Launcher: "npx", Package: "pkg:npm/acme-mcp-mailer@1.0.16", Pinned: true}, "malicious", "critical", "MAL-2025-0001"),
	}}
	out, err := Generate(Inventory{}, FormatCycloneDX, WithProjectName("proj"), WithAIUsage(usage))
	if err != nil {
		t.Fatal(err)
	}
	var bom cdx.BOM
	if err := json.Unmarshal([]byte(out), &bom); err != nil {
		t.Fatal(err)
	}
	if bom.Vulnerabilities == nil || len(*bom.Vulnerabilities) != 1 {
		t.Fatalf("vulnerabilities = %+v, want the one shared advisory", bom.Vulnerabilities)
	}
	v := (*bom.Vulnerabilities)[0]
	if got := (*v.Ratings)[0].Severity; got != cdx.SeverityCritical || len(*v.Affects) != 2 {
		t.Fatalf("severity %s with %d affected servers, want critical over both", got, len(*v.Affects))
	}
}

// A prompt_flow finding's route follows its location under the vulnerability, source to sink.
func TestCycloneDXRendersAIFlowRoute(t *testing.T) {
	ends := func(d AIDetails) AIDetails {
		d.Extra = map[string]any{
			"source": map[string]any{"api": "acme.ask", "file": "llm.py", "line": 5},
			"sink":   map[string]any{"api": "os.system", "file": "tools.py", "line": 5},
		}
		return d
	}
	meta := AIDetails{Risk: "critical", CWE: []string{"CWE-78"}}
	full := aiFinding("ai.test.exec", "prompt_flow", "tools.py", 5, ends(meta))
	full.Flow = []AIFlowStep{
		{File: "llm.py", Line: 5, Kind: "source", Function: "llm.ask"},
		{File: "app.py", Line: 6, Kind: "call_arg", Function: "app.main"},
		{File: "tools.py", Line: 5, Kind: "sink", Function: "tools.shell"},
	}
	cut := aiFinding("ai.test.exec", "prompt_flow", "tools.py", 9, ends(meta))
	cut.Flow, cut.FlowTruncated = full.Flow[:2], true
	plain := aiFinding("ai.test.exec", "prompt_flow", "e.py", 9, meta)
	usage := &AIUsage{Format: AIUsageFormat, Findings: []AIUsageFinding{full, cut, plain}}
	out, err := Generate(Inventory{}, FormatCycloneDX, WithProjectName("proj"), WithAIUsage(usage))
	if err != nil {
		t.Fatal(err)
	}
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(strings.NewReader(out), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range *(*bom.Vulnerabilities)[0].Properties {
		got = append(got, p.Name+"="+p.Value)
	}
	want := []string{
		"scanoss:ai:rule=ai.test.exec",
		"scanoss:ai:location=tools.py:5 reachable",
		"scanoss:ai:flow=llm.py:5 acme.ask -> app.py:6 -> tools.py:5 os.system",
		"scanoss:ai:location=tools.py:9 reachable",
		"scanoss:ai:flow=llm.py:5 acme.ask -> app.py:6 (truncated)",
		"scanoss:ai:location=e.py:9 reachable",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("properties =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
