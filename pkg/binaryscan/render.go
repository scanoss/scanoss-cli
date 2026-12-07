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

package binaryscan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/uuid"
	"github.com/package-url/packageurl-go"
	"github.com/scanoss/binscan/features"

	"github.com/scanoss/scanoss.go/internal/config"
)

// Output formats of Render.
const (
	FormatJSON      = "json"
	FormatCycloneDX = "cyclonedx"
)

// The CycloneDX properties carry what the format has no field for.
const (
	propCandidates = "scanoss:candidate_versions"
	propConfidence = "scanoss:confidence"
	propScore      = "scanoss:score"
	propEvidence   = "scanoss:evidence"
	propVia        = "scanoss:identified_via"
	propKB         = "scanoss:binary_kb_tables"
)

// Render writes the report in the given format: the JSON document, or a CycloneDX 1.6 BOM.
func Render(report *Report, format, project string) (string, error) {
	switch format {
	case FormatJSON:
		raw, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return "", fmt.Errorf("binaryscan: encode the report: %w", err)
		}
		return string(raw), nil
	case FormatCycloneDX:
		return renderCycloneDX(report, project)
	}
	return "", fmt.Errorf("binaryscan: unsupported format %q (want json or cyclonedx)", format)
}

// bomComponent accumulates the occurrences of one purl@version.
type bomComponent struct {
	comp      cdx.Component
	locations map[string]string
}

func renderCycloneDX(report *Report, project string) (string, error) {
	bom := cdx.NewBOM()
	bom.SerialNumber = "urn:uuid:" + uuid.NewString()
	bom.Metadata = &cdx.Metadata{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{{
			Type: cdx.ComponentTypeApplication, Name: config.AppName, Version: config.AppVersion,
		}}},
		Component: &cdx.Component{BOMRef: project, Type: cdx.ComponentTypeApplication, Name: project},
	}
	if report.KB != nil && report.KB.Tables != "" {
		bom.Metadata.Properties = &[]cdx.Property{{Name: propKB, Value: report.KB.Tables}}
	}

	found := map[string]*bomComponent{}
	var order []string
	add := func(c cdx.Component, path string, truncated bool) {
		bc, ok := found[c.BOMRef]
		if !ok {
			bc = &bomComponent{comp: c, locations: map[string]string{}}
			found[c.BOMRef] = bc
			order = append(order, c.BOMRef)
		}
		note := ""
		if truncated {
			note = "truncated: the file had more hashes than the API takes"
		}
		bc.locations[path] = note
	}
	for _, a := range report.Artifacts {
		for _, c := range a.Components {
			add(identified(c), a.Path, a.Truncated)
		}
		for _, m := range a.Metadata {
			// A claim without a purl (a NEEDED library) names nothing a BOM can list.
			if m.PURL == "" {
				continue
			}
			add(claimed(m), a.Path, a.Truncated)
		}
	}

	comps := make([]cdx.Component, 0, len(order))
	for _, ref := range order {
		bc := found[ref]
		paths := make([]string, 0, len(bc.locations))
		for p := range bc.locations {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		occ := make([]cdx.EvidenceOccurrence, 0, len(paths))
		for _, p := range paths {
			occ = append(occ, cdx.EvidenceOccurrence{Location: p, AdditionalContext: bc.locations[p]})
		}
		bc.comp.Evidence = &cdx.Evidence{Occurrences: &occ}
		comps = append(comps, bc.comp)
	}
	bom.Components = &comps

	var buf bytes.Buffer
	enc := cdx.NewBOMEncoder(&buf, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	if err := enc.EncodeVersion(bom, cdx.SpecVersion1_6); err != nil {
		return "", fmt.Errorf("binaryscan: serialize the CycloneDX document: %w", err)
	}
	return buf.String(), nil
}

// identified is the component the API named. With no single version (a range of candidates or
// unknown) it carries none, and the candidates are a property: a purl@version the evidence
// does not support would be a claim nobody made.
func identified(c Component) cdx.Component {
	out := bomEntry(c.PURL, c.Version)
	props := []cdx.Property{{Name: propVia, Value: "binary-hashes"}}
	if c.Version == "" && len(c.Versions) > 0 {
		props = append(props, cdx.Property{Name: propCandidates, Value: strings.Join(c.Versions, ",")})
	}
	if c.Confidence != "" {
		props = append(props, cdx.Property{Name: propConfidence, Value: c.Confidence})
	}
	props = append(props,
		cdx.Property{Name: propScore, Value: strconv.FormatFloat(c.Evidence.Score, 'f', -1, 64)},
		cdx.Property{Name: propEvidence, Value: fmt.Sprintf("codesig_specific=%d strings_specific=%d tables=%d",
			c.Evidence.CodesigSpecific, c.Evidence.StringsSpecific, c.Evidence.Tables)},
	)
	out.Properties = &props
	return out
}

// claimed is a component the binary states about itself.
func claimed(m features.Claim) cdx.Component {
	purl, version := m.PURL, m.Version
	if p, err := packageurl.FromString(m.PURL); err == nil && p.Version != "" {
		version = p.Version
		p.Version = ""
		purl = p.ToString()
	}
	out := bomEntry(purl, version)
	out.Properties = &[]cdx.Property{{Name: propVia, Value: m.Via}}
	return out
}

// bomEntry is a library component for a purl without version, and the version when known.
func bomEntry(purl, version string) cdx.Component {
	ref, full := purl, purl
	if version != "" {
		full = purl + "@" + version
		ref = full
	}
	c := cdx.Component{BOMRef: ref, Type: cdx.ComponentTypeLibrary, Name: purl, Version: version, PackageURL: full}
	if p, err := packageurl.FromString(purl); err == nil {
		c.Name, c.Group = p.Name, p.Namespace
	}
	return c
}
