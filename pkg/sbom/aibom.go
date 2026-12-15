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
	servers := mcpServers{refs: map[string]string{}}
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

// mcpServers gives each MCP server one bom-ref, mcp:<name>; a server of the same name that runs
// something else gets a numbered one.
type mcpServers struct {
	refs map[string]string // name + package or url -> bom-ref
	used map[string]bool
}

func (m *mcpServers) ref(name, identity string) (string, bool) {
	if ref, ok := m.refs[name+"\x00"+identity]; ok {
		return ref, false
	}
	if m.used == nil {
		m.used = map[string]bool{}
	}
	ref := "mcp:" + name
	for n := 2; m.used[ref]; n++ {
		ref = "mcp:" + name + "-" + strconv.Itoa(n)
	}
	m.used[ref] = true
	m.refs[name+"\x00"+identity] = ref
	return ref, true
}

// add renders one MCP server finding: a component when it runs locally, a service when remote,
// and its advisories as vulnerabilities.
func (m *mcpServers) add(f AIUsageFinding, meta AIDetails, comps map[string]*cdx.Component, services map[string]*cdx.Service, vulns map[string]*cdx.Vulnerability) {
	server, verdict := AIMCPServer{}, AIMCPVerdict{}
	if meta.MCP != nil {
		server = *meta.MCP
	}
	if meta.Verdict != nil {
		verdict = *meta.Verdict
	}
	name, pkg, url := server.Name, server.Package, server.URL
	// A finding that names no server is still a named component: by its api, else its file.
	if name == "" {
		if name = meta.API; name == "" {
			name = f.File
		}
		server.Name = name
	}
	role, _ := meta.Extra["role"].(string)
	ref, isNew := m.ref(name, pkg+url)
	line := f.Line
	if server.Transport == "stdio" || url == "" {
		c := comps[ref]
		if isNew {
			c = &cdx.Component{BOMRef: ref, Type: cdx.ComponentTypeApplication, Name: name, Evidence: &cdx.Evidence{Occurrences: &[]cdx.EvidenceOccurrence{}}}
			if p, err := packageurl.FromString(pkg); err == nil && pkg != "" {
				c.Group, c.Name, c.Version, c.PackageURL = p.Namespace, p.Name, p.Version, pkg
			}
			c.Properties = mcpProperties(server, verdict, role)
			comps[ref] = c
		}
		*c.Evidence.Occurrences = append(*c.Evidence.Occurrences, cdx.EvidenceOccurrence{Location: f.File, Line: &line})
	} else {
		svc := services[ref]
		if isNew {
			svc = &cdx.Service{BOMRef: ref, Name: name, Endpoints: &[]string{url}, Properties: mcpProperties(server, verdict, role)}
			services[ref] = svc
		}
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

func mcpProperties(server AIMCPServer, verdict AIMCPVerdict, role string) *[]cdx.Property {
	props := []cdx.Property{{Name: aiPropPrefix + "type", Value: mcpCategory}}
	for _, p := range []struct{ key, value string }{
		{"mcp:name", server.Name},
		{"mcp:transport", server.Transport},
		{"mcp:role", role},
		{"mcp:launcher", server.Launcher},
		{"mcp:url", server.URL},
		{"mcp:verdict", verdict.Status},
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
	return &props
}
