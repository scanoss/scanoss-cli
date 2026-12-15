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
	"net/url"
	"sort"
	"strconv"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/package-url/packageurl-go"
)

// AI usage in CycloneDX: each provider is a service, each named model a machine-learning-model
// component, each local MCP server an application component and each remote one a service, and
// each risk above info a vulnerability affecting them. What has no CycloneDX field travels as
// scanoss:ai:* properties.
const aiPropPrefix = "scanoss:ai:"

// appendAIUsage adds the AI usage report to bom; projectRef is the project component's bom-ref,
// which a risk with no model or service affects.
func appendAIUsage(bom *cdx.BOM, u *AIUsage, projectRef string) {
	if u == nil || len(u.Findings) == 0 {
		return
	}
	services := map[string]*cdx.Service{}
	models := map[string]*cdx.Component{}
	vulns := map[string]*cdx.Vulnerability{}
	servers := mcpServers{refs: map[string]string{}, used: map[string]bool{}}
	for _, f := range u.Findings {
		meta := f.Metadata.AI
		if f.Category == mcpCategory {
			servers.add(f, meta, models, services, vulns)
			continue
		}
		provider, model := meta.Provider, meta.Model
		var refs []string
		if provider != "" && (f.Category == "model_usage" || f.Category == "prompt_flow") {
			ref := "svc:" + provider
			if services[ref] == nil {
				services[ref] = &cdx.Service{BOMRef: ref, Name: provider}
			}
			refs = append(refs, ref)
		}
		if model != "" {
			ref := "model:" + provider + "/" + model
			c := models[ref]
			if c == nil {
				c = &cdx.Component{BOMRef: ref, Type: cdx.ComponentTypeMachineLearningModel, Name: model, Evidence: &cdx.Evidence{Occurrences: &[]cdx.EvidenceOccurrence{}}}
				if provider == "huggingface" {
					c.PackageURL = "pkg:huggingface/" + model
				}
				props := []cdx.Property{{Name: aiPropPrefix + "type", Value: f.Category}}
				if provider != "" {
					props = append(props, cdx.Property{Name: aiPropPrefix + "provider", Value: provider})
				}
				if services["svc:"+provider] != nil {
					props = append(props, cdx.Property{Name: aiPropPrefix + "service", Value: "svc:" + provider})
				}
				c.Properties = &props
				models[ref] = c
			}
			line := f.Line
			*c.Evidence.Occurrences = append(*c.Evidence.Occurrences, cdx.EvidenceOccurrence{Location: f.File, Line: &line})
			refs = append(refs, ref)
		}
		risk := meta.Risk
		if risk == "" || strings.EqualFold(risk, "info") {
			continue
		}
		v := vulns[f.RuleID]
		if v == nil {
			v = &cdx.Vulnerability{
				ID:         aiVulnerabilityID(f.RuleID),
				Source:     &cdx.Source{Name: "SCANOSS"},
				Ratings:    &[]cdx.VulnerabilityRating{{Severity: mapSeverity(risk), Method: cdx.ScoringMethodOther}},
				Affects:    &[]cdx.Affects{},
				Properties: &[]cdx.Property{{Name: aiPropPrefix + "rule", Value: f.RuleID}},
			}
			if cwes := aiCWEs(meta.CWE); len(cwes) > 0 {
				v.CWEs = &cwes
			}
			if owasp := meta.OWASP; owasp != "" {
				*v.Properties = append(*v.Properties, cdx.Property{Name: aiPropPrefix + "owasp", Value: owasp})
			}
			vulns[f.RuleID] = v
		}
		if len(refs) == 0 {
			refs = []string{projectRef}
		}
		for _, ref := range refs {
			addAffects(v, ref)
		}
		// One per finding: where the risk is and whether that code runs.
		*v.Properties = append(*v.Properties, cdx.Property{Name: aiPropPrefix + "location", Value: f.File + ":" + strconv.Itoa(f.Line) + " " + f.Reachability})
		if route := aiFlowRoute(f, meta); route != "" {
			*v.Properties = append(*v.Properties, cdx.Property{Name: aiPropPrefix + "flow", Value: route})
		}
	}
	if len(services) > 0 {
		list := make([]cdx.Service, 0, len(services))
		for _, ref := range sortedKeys(services) {
			list = append(list, *services[ref])
		}
		bom.Services = &list
	}
	comps := []cdx.Component{}
	if bom.Components != nil {
		comps = *bom.Components
	}
	for _, ref := range sortedKeys(models) {
		comps = append(comps, *models[ref])
	}
	bom.Components = &comps
	if len(vulns) > 0 {
		list := []cdx.Vulnerability{}
		if bom.Vulnerabilities != nil {
			list = *bom.Vulnerabilities
		}
		for _, id := range sortedKeys(vulns) {
			list = append(list, *vulns[id])
		}
		bom.Vulnerabilities = &list
	}
}

// aiFlowRoute is a finding's route as `file:line` steps from source to sink, with the source and
// sink APIs; empty when the finding has no route.
func aiFlowRoute(f AIUsageFinding, meta AIDetails) string {
	steps := make([]string, 0, len(f.Flow))
	for _, s := range f.Flow {
		step := s.File + ":" + strconv.Itoa(s.Line)
		if s.Kind == "source" || s.Kind == "sink" {
			if end, ok := meta.Extra[s.Kind].(map[string]any); ok {
				if api, _ := end["api"].(string); api != "" {
					step += " " + api
				}
			}
		}
		steps = append(steps, step)
	}
	route := strings.Join(steps, " -> ")
	if route != "" && f.FlowTruncated {
		route += " (truncated)"
	}
	return route
}

// aiVulnerabilityID names the risk a rule reports, e.g. SCANOSS-AI-MODEL-LOAD-TORCH-LOAD.
func aiVulnerabilityID(ruleID string) string {
	return "SCANOSS-" + strings.ToUpper(strings.NewReplacer(".", "-", "_", "-").Replace(ruleID))
}

// aiCWEs reads a cwe list ("CWE-94", 94) as numbers.
func aiCWEs(list []string) []int {
	var out []int
	for _, item := range list {
		s := strings.TrimPrefix(strings.ToUpper(item), "CWE-")
		if n, err := strconv.Atoi(s); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func addAffects(v *cdx.Vulnerability, ref string) {
	for _, a := range *v.Affects {
		if a.Ref == ref {
			return
		}
	}
	*v.Affects = append(*v.Affects, cdx.Affects{Ref: ref})
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

const mcpCategory = "mcp_server"

// mcpServers gives each MCP server its component. Identity rule:
//
//   - A server is identified by its name (the config key, or the name the code gives it) and
//     its launch data: the package, the URL, the launcher when it has neither, and the source
//     text of what the code passes as an expression. Findings that agree on both are one
//     component, which keeps every occurrence.
//   - A server with no name is identified by where it is written, file:line, and is never
//     merged with another one.
//   - The bom-ref is mcp:<name> or mcp:<file>:<line>. A server of the same name with other
//     launch data takes a numbered one, mcp:<name>-2, in the order of the findings.
//   - The component's name is its package's when it has one (as its purl says), else the
//     server's name, else the URL's host, else "<api> (<file>:<line>)". The server's own name
//     is always the scanoss:ai:mcp:name property, and only that.
//
// A server that runs locally is an application component with its occurrences as evidence; a
// remote one is a service, which has no evidence field, so its occurrences are
// scanoss:ai:location properties. Both carry the same scanoss:ai:mcp:* properties.
type mcpServers struct {
	refs map[string]string // identity base + launch data -> bom-ref
	used map[string]bool
}

// mcpServerOf reads the server and verdict of an MCP finding.
func mcpServerOf(meta AIDetails) (AIMCPServer, AIMCPVerdict) {
	server, verdict := AIMCPServer{}, AIMCPVerdict{}
	if meta.MCP != nil {
		server = *meta.MCP
	}
	if meta.Verdict != nil {
		verdict = *meta.Verdict
	}
	return server, verdict
}

// mcpExpressions are the *_expr fields of a finding: what the code passes as an expression.
func mcpExpressions(meta AIDetails) []cdx.Property {
	var out []cdx.Property
	for _, k := range sortedKeys(meta.Extra) {
		if v, ok := meta.Extra[k].(string); ok && v != "" && strings.HasSuffix(k, "_expr") {
			out = append(out, cdx.Property{Name: aiPropPrefix + "mcp:" + k, Value: v})
		}
	}
	return out
}

// mcpIdentity is the base of a server's identity (its name, else where it is written) and its
// launch data.
func mcpIdentity(f AIUsageFinding, meta AIDetails) (base, data string) {
	server, _ := mcpServerOf(meta)
	if base = server.Name; base == "" {
		base = f.File + ":" + strconv.Itoa(f.Line)
	}
	parts := []string{server.Package, server.URL}
	if server.Package == "" && server.URL == "" {
		parts = append(parts, server.Launcher)
	}
	for _, p := range mcpExpressions(meta) {
		parts = append(parts, p.Name+"="+p.Value)
	}
	return base, strings.Join(parts, "\x00")
}

func (m *mcpServers) ref(f AIUsageFinding, meta AIDetails) string {
	base, data := mcpIdentity(f, meta)
	key := base + "\x00" + data
	if ref, ok := m.refs[key]; ok {
		return ref
	}
	ref := "mcp:" + base
	for n := 2; m.used[ref]; n++ {
		ref = "mcp:" + base + "-" + strconv.Itoa(n)
	}
	m.used[ref] = true
	m.refs[key] = ref
	return ref
}

// mcpDisplayName names a server with no package: its own name, else its URL's host, else the
// api that makes it and where.
func mcpDisplayName(f AIUsageFinding, meta AIDetails, server AIMCPServer) string {
	if server.Name != "" {
		return server.Name
	}
	if u, err := url.Parse(server.URL); err == nil && u.Host != "" {
		return u.Host
	}
	at := f.File + ":" + strconv.Itoa(f.Line)
	if meta.API == "" {
		return at
	}
	return meta.API + " (" + at + ")"
}

// add renders one MCP server finding: a component when it runs locally, a service when remote,
// and its advisories as vulnerabilities.
func (m *mcpServers) add(f AIUsageFinding, meta AIDetails, comps map[string]*cdx.Component, services map[string]*cdx.Service, vulns map[string]*cdx.Vulnerability) {
	server, verdict := mcpServerOf(meta)
	name, pkg := mcpDisplayName(f, meta, server), server.Package
	ref := m.ref(f, meta)
	line := f.Line
	if server.Transport == "stdio" || server.URL == "" {
		c := comps[ref]
		if c == nil {
			c = &cdx.Component{BOMRef: ref, Type: cdx.ComponentTypeApplication, Name: name, Evidence: &cdx.Evidence{Occurrences: &[]cdx.EvidenceOccurrence{}}}
			if p, err := packageurl.FromString(pkg); err == nil && pkg != "" {
				c.Group, c.Name, c.Version, c.PackageURL = p.Namespace, p.Name, p.Version, pkg
			}
			c.Properties = mcpProperties(server, verdict, meta)
			comps[ref] = c
		}
		addMCPAPI(c.Properties, meta.API)
		*c.Evidence.Occurrences = append(*c.Evidence.Occurrences, cdx.EvidenceOccurrence{Location: f.File, Line: &line})
	} else {
		svc := services[ref]
		if svc == nil {
			// The URL is the service's endpoint, not a property too.
			endpoint := server.URL
			server.URL = ""
			svc = &cdx.Service{BOMRef: ref, Name: name, Endpoints: &[]string{endpoint}, Properties: mcpProperties(server, verdict, meta)}
			services[ref] = svc
		}
		addMCPAPI(svc.Properties, meta.API)
		// A service has no evidence field; where it is declared travels as a property.
		*svc.Properties = append(*svc.Properties, cdx.Property{Name: aiPropPrefix + "location", Value: f.File + ":" + strconv.Itoa(f.Line)})
	}
	risk := meta.Risk
	if risk == "" || strings.EqualFold(risk, "info") {
		return
	}
	ids := verdict.IDs
	source := func(id string) *cdx.Source {
		return &cdx.Source{Name: "OSV", URL: "https://osv.dev/vulnerability/" + id}
	}
	// A risk no advisory names (an unpinned server) is SCANOSS's own, named after rule and verdict.
	if status := verdict.Status; len(ids) == 0 && status != "" {
		ids = []string{aiVulnerabilityID(f.RuleID + "." + status)}
		source = func(string) *cdx.Source { return &cdx.Source{Name: "SCANOSS"} }
	}
	for _, id := range ids {
		if id == "" {
			continue
		}
		v := vulns[id]
		if v == nil {
			v = &cdx.Vulnerability{
				ID:         id,
				Source:     source(id),
				Ratings:    &[]cdx.VulnerabilityRating{{Severity: mapSeverity(risk), Method: cdx.ScoringMethodOther}},
				Affects:    &[]cdx.Affects{},
				Properties: &[]cdx.Property{{Name: aiPropPrefix + "rule", Value: f.RuleID}},
			}
			if cwes := aiCWEs(meta.CWE); len(cwes) > 0 {
				v.CWEs = &cwes
			}
			if owasp := meta.OWASP; owasp != "" {
				*v.Properties = append(*v.Properties, cdx.Property{Name: aiPropPrefix + "owasp", Value: owasp})
			}
			vulns[id] = v
		}
		raiseRating(v, mapSeverity(risk))
		addAffects(v, ref)
	}
}

// addMCPAPI records each distinct api a merged server is made by, one mcp:api property per api,
// as locations are one property each.
func addMCPAPI(props *[]cdx.Property, api string) {
	if api == "" {
		return
	}
	// Where mcpProperties puts it: after the last api, else after the type and the name.
	name, at := aiPropPrefix+"mcp:api", 0
	for i, p := range *props {
		switch {
		case p.Name == name && p.Value == api:
			return
		case p.Name == name || p.Name == aiPropPrefix+"mcp:name":
			at = i
		}
	}
	*props = append((*props)[:at+1], append([]cdx.Property{{Name: name, Value: api}}, (*props)[at+1:]...)...)
}

// severityRank orders CycloneDX severities from the least to the most severe.
var severityRank = map[cdx.Severity]int{
	cdx.SeverityNone: 1, cdx.SeverityInfo: 2, cdx.SeverityLow: 3, cdx.SeverityMedium: 4, cdx.SeverityHigh: 5, cdx.SeverityCritical: 6,
}

// raiseRating keeps an advisory shared by several MCP servers at the highest risk among them.
func raiseRating(v *cdx.Vulnerability, severity cdx.Severity) {
	if v.Ratings == nil || len(*v.Ratings) == 0 {
		return
	}
	if r := &(*v.Ratings)[0]; severityRank[severity] > severityRank[r.Severity] {
		r.Severity = severity
	}
}

// mcpProperties are the properties every MCP server carries, in one order: what it is, how it
// is reached, its verdict, and what the code passes as an expression.
func mcpProperties(server AIMCPServer, verdict AIMCPVerdict, meta AIDetails) *[]cdx.Property {
	role, _ := meta.Extra["role"].(string)
	props := []cdx.Property{{Name: aiPropPrefix + "type", Value: mcpCategory}}
	for _, p := range []struct{ key, value string }{
		{"mcp:name", server.Name},
		{"mcp:api", meta.API},
		{"mcp:transport", server.Transport},
		{"mcp:role", role},
		{"mcp:launcher", server.Launcher},
		{"mcp:url", server.URL},
		{"mcp:verdict", verdict.Status},
		{"mcp:verdict_ids", strings.Join(verdict.IDs, ",")},
	} {
		if p.value != "" {
			props = append(props, cdx.Property{Name: aiPropPrefix + p.key, Value: p.value})
		}
	}
	if server.Package != "" {
		props = append(props, cdx.Property{Name: aiPropPrefix + "mcp:pinned", Value: strconv.FormatBool(server.Pinned)})
	}
	if server.Placeholder {
		props = append(props, cdx.Property{Name: aiPropPrefix + "mcp:placeholder", Value: "true"})
	}
	props = append(props, mcpExpressions(meta)...)
	return &props
}
