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
	"fmt"
	"log/slog"
)

// Input formats Parse recognizes.
const (
	InputRaw       = "raw"
	InputCycloneDX = "cyclonedx"
	InputSPDX      = "spdx"
)

// Document is an SBOM Parse read: its inventory and, from a raw document, the project it names and
// its AI usage.
type Document struct {
	// Format is the input's format: InputRaw, InputCycloneDX or InputSPDX.
	Format    string
	Inventory Inventory
	Project   string
	AIUsage   *AIUsage
}

// Parse reads a scanoss raw document, a CycloneDX or an SPDX document, telling them apart by their
// content: CycloneDX and SPDX by their markers, anything else as a raw document (ParseRaw).
func Parse(data []byte) (Document, error) {
	var probe struct {
		BOMFormat   string `json:"bomFormat"`
		SPDXVersion string `json:"spdxVersion"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return Document{}, fmt.Errorf("input is not valid JSON: %w", err)
	}
	switch {
	case probe.BOMFormat == "CycloneDX":
		inv, err := ParseCycloneDX(data)
		return Document{Format: InputCycloneDX, Inventory: inv}, err
	case probe.SPDXVersion != "":
		inv, err := ParseSPDX(data)
		return Document{Format: InputSPDX, Inventory: inv}, err
	}
	inv, err := ParseRaw(data)
	if err != nil {
		return Document{}, fmt.Errorf("unrecognized input: not a scanoss raw inventory, CycloneDX, or SPDX document: %w", err)
	}
	var doc RawDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return Document{}, err
	}
	return Document{Format: InputRaw, Inventory: inv, Project: doc.Metadata.Project, AIUsage: doc.AIUsage}, nil
}

// Convert reads an SBOM as Parse does and writes it in format. A raw document's project and AI
// usage are kept; data the target cannot represent is dropped with a warning.
func Convert(data []byte, format Format, opts ...Option) (string, error) {
	doc, err := Parse(data)
	if err != nil {
		return "", err
	}
	if format == FormatSPDX {
		if n := len(doc.Inventory.Vulnerabilities); n > 0 {
			slog.Warn("spdx cannot represent vulnerabilities; omitted from the SPDX document", "dropped", n)
		}
		if doc.AIUsage != nil && len(doc.AIUsage.Findings) > 0 {
			slog.Warn("spdx cannot represent AI usage; omitted from the SPDX document", "dropped", len(doc.AIUsage.Findings))
		}
	}
	base := []Option{WithAIUsage(doc.AIUsage)}
	if doc.Project != "" {
		base = append(base, WithProjectName(doc.Project))
	}
	return Generate(doc.Inventory, format, append(base, opts...)...)
}
