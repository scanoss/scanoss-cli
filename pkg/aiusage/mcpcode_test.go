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
	"context"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"

	"github.com/scanoss/scanoss.go/pkg/sbom"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files of the MCP-in-code scan")

// goldenFinding is what the raw report says of one MCP server in code.
type goldenFinding struct {
	RuleID string         `json:"rule_id"`
	File   string         `json:"file"`
	Line   int            `json:"line"`
	AI     sbom.AIDetails `json:"ai"`
}

// The MCP servers code launches or connects to, from fixture to raw report and to CycloneDX,
// finding by finding and component by component.
//
// The identity rule (pkg/sbom/aibom.go, mcpServers) has a case each: unnamed servers in two files
// stay two components with their own launcher (app.py:32, tools/smoke.py:6); one name with
// different launch data takes numbered refs (math, weather); one name with the same data is one
// component with both occurrences and both apis (remote); an expression-only server says what the
// code passes (app.py:36); every spelling of streamable HTTP is http (tools/smoke.py:17-19); a verdict
// with ids carries them (app.py:18); a name that is no literal is kept as text and the server stays
// unnamed (app.py:91). Configs follow the same rule: a verdict's ids (.mcp.json mailer), one name
// with another package or launcher (notes, local) and one name with the same data (fetch).
func TestScanMCPInCodeGolden(t *testing.T) {
	report, err := Scan(context.Background(), "testdata/mcpcode/project", Options{RulesDir: "testdata/mcpcode/rules", Vulnerabilities: vulnerabilitiesAPI(t)})
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]goldenFinding, 0, len(report.Findings))
	for _, f := range report.Findings {
		raw = append(raw, goldenFinding{f.RuleID, f.File, f.Line, f.Metadata.AI})
	}
	golden(t, "testdata/mcpcode/expected.raw.json", raw)

	out, err := sbom.Generate(sbom.Inventory{}, sbom.FormatCycloneDX, sbom.WithProjectName("p"), sbom.WithAIUsage(report))
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Components []map[string]any `json:"components"`
		Services   []map[string]any `json:"services"`
	}
	if err := json.Unmarshal([]byte(out), &bom); err != nil {
		t.Fatal(err)
	}
	servers := map[string][]map[string]any{"components": {}, "services": {}}
	for kind, list := range map[string][]map[string]any{"components": bom.Components, "services": bom.Services} {
		for _, c := range list {
			ref, _ := c["bom-ref"].(string)
			if !strings.HasPrefix(ref, "mcp:") {
				continue
			}
			if name, _ := c["name"].(string); name == "" {
				t.Errorf("%s %s has no name", kind, ref)
			}
			servers[kind] = append(servers[kind], c)
		}
	}
	golden(t, "testdata/mcpcode/expected.cdx.json", servers)
}

// golden compares v, as indented JSON, with the file at path; -update rewrites the file.
func golden(t *testing.T, path string, v any) {
	t.Helper()
	got, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *updateGolden {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("%s differs; run with -update and review the diff\n got:\n%s", path, got)
	}
}
