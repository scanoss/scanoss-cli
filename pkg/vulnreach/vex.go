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

package vulnreach

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/uuid"
	"github.com/scanoss/reach/appreach"
	engine "github.com/scanoss/reach/vulnreach"

	"github.com/scanoss/scanoss.go/internal/config"
)

// The VEX properties carry what CycloneDX has no field for.
const (
	vexVerdictProp = "scanoss:reachability"
	vexReasonProp  = "scanoss:reachability_reason"
	vexChainProp   = "scanoss:call_chain"
	// vexRulesVersionProp, on the document, is the vulnerability rules version the SCANOSS API
	// answered with in online mode.
	vexRulesVersionProp = "scanoss:vuln_rules_version"
)

// vexAnalysis maps a verdict to the CycloneDX VEX analysis it is reported as. ok is false for a
// verdict with no statement (not_analyzed).
//
//	reachable    exploitable
//	unreachable  not_affected, justification code_not_reachable
//	conditional  in_triage
//	unknown      in_triage
func vexAnalysis(v engine.AdvisoryVerdict) (analysis cdx.VulnerabilityAnalysis, ok bool) {
	switch v.Verdict {
	case engine.Reachable:
		analysis.State = cdx.IASExploitable
	case engine.Unreachable:
		analysis.State = cdx.IASNotAffected
		analysis.Justification = cdx.IAJCodeNotReachable
	case engine.Conditional, engine.Unknown:
		analysis.State = cdx.IASInTriage
	default:
		return analysis, false
	}
	detail := string(v.Verdict)
	if v.Reason != "" {
		detail += " (" + v.Reason + ")"
	}
	if chain := shortestChain(v); chain != "" {
		detail += ": " + chain
	}
	analysis.Detail = detail
	return analysis, true
}

// renderVEX writes a CycloneDX 1.6 VEX: one vulnerability per dependency and advisory, with the
// reachability verdict as its analysis. A not_analyzed verdict has no statement.
func renderVEX(report *Report, project string) (string, error) {
	bom := cdx.NewBOM()
	bom.SerialNumber = "urn:uuid:" + uuid.NewString()
	bom.Metadata = &cdx.Metadata{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{{
			Type: cdx.ComponentTypeApplication, Name: config.AppName, Version: config.AppVersion,
		}}},
		Component: &cdx.Component{BOMRef: project, Type: cdx.ComponentTypeApplication, Name: project},
	}

	if report.VulnRulesVersion != "" {
		bom.Metadata.Properties = &[]cdx.Property{{Name: vexRulesVersionProp, Value: report.VulnRulesVersion}}
	}

	var comps []cdx.Component
	var vulns []cdx.Vulnerability
	seen := map[string]bool{}
	for _, v := range report.Verdicts {
		analysis, ok := vexAnalysis(v)
		if !ok {
			continue
		}
		ref := v.Purl + "@" + v.Version
		if !seen[ref] {
			seen[ref] = true
			comps = append(comps, vexComponent(v.Purl, v.Version, ref))
		}
		vuln := cdx.Vulnerability{
			BOMRef:   v.Advisory + "|" + ref,
			ID:       v.Advisory,
			Analysis: &analysis,
			Affects:  &[]cdx.Affects{{Ref: ref}},
		}
		if severity := vexSeverity(v.Severity); severity != "" {
			vuln.Ratings = &[]cdx.VulnerabilityRating{{Severity: severity}}
		}
		props := []cdx.Property{{Name: vexVerdictProp, Value: string(v.Verdict)}}
		if v.Reason != "" {
			props = append(props, cdx.Property{Name: vexReasonProp, Value: v.Reason})
		}
		if chain := shortestChain(v); chain != "" {
			props = append(props, cdx.Property{Name: vexChainProp, Value: chain})
		}
		for _, alias := range v.Aliases {
			props = append(props, cdx.Property{Name: "scanoss:alias", Value: alias})
		}
		vuln.Properties = &props
		vulns = append(vulns, vuln)
	}
	bom.Components = &comps
	if len(vulns) > 0 {
		bom.Vulnerabilities = &vulns
	}

	var buf bytes.Buffer
	enc := cdx.NewBOMEncoder(&buf, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	if err := enc.EncodeVersion(bom, cdx.SpecVersion1_6); err != nil {
		return "", fmt.Errorf("error serializing CycloneDX document: %w", err)
	}
	return buf.String(), nil
}

func vexComponent(purl, version, ref string) cdx.Component {
	c := cdx.Component{BOMRef: ref, Type: cdx.ComponentTypeLibrary, Name: purl, Version: version, PackageURL: ref}
	if p, err := appreach.ParsePurl(purl); err == nil {
		c.Name = p.Name
		c.Group = p.Namespace
	}
	return c
}

func vexSeverity(s string) cdx.Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return cdx.SeverityCritical
	case "high":
		return cdx.SeverityHigh
	case "medium", "moderate":
		return cdx.SeverityMedium
	case "low":
		return cdx.SeverityLow
	case "":
		return ""
	}
	return cdx.SeverityUnknown
}
