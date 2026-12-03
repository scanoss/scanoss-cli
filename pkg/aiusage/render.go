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

	"github.com/scanoss/scanoss.go/internal/config"
	"github.com/scanoss/scanoss.go/pkg/sbom"
)

// Format is a format Render writes a report in.
type Format string

const (
	// FormatRaw is a SCANOSS raw document holding only the ai_usage section.
	FormatRaw Format = "raw"
	// FormatCycloneDX is a CycloneDX AIBOM.
	FormatCycloneDX Format = "cyclonedx"
)

// Render writes a report as the ai-usage command does, naming project in the document metadata.
func Render(report *sbom.AIUsage, format Format, project string) (string, error) {
	switch format {
	case FormatCycloneDX:
		out, err := sbom.Generate(sbom.Inventory{}, sbom.FormatCycloneDX, sbom.WithProjectName(project), sbom.WithAIUsage(report))
		if err != nil {
			return "", fmt.Errorf("error generating cyclonedx output: %w", err)
		}
		return out, nil
	case FormatRaw:
		doc := sbom.NewRawDocument(sbom.Inventory{}, sbom.RawMetadata{Tool: config.AppName, ToolVersion: config.AppVersion, Project: project})
		doc.AIUsage = report
		raw, err := doc.Marshal()
		if err != nil {
			return "", fmt.Errorf("error encoding results: %w", err)
		}
		return raw, nil
	}
	return "", fmt.Errorf("aiusage: unsupported format %q (want raw or cyclonedx)", format)
}
