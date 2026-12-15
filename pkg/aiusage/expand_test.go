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
	"strings"
	"testing"

	"github.com/scanoss/reach/cardmatch"

	"github.com/scanoss/scanoss.go/pkg/sbom"
)

// A multi-server config in code is one finding per server, each named by its key, and each a
// named CycloneDX component or service.
func TestExpandServersMultiServer(t *testing.T) {
	rule := map[string]any{"type": "mcp_server", "api": "MultiServerMCPClient", "command": "$command", "connections_expr": "$CONNECTIONS_EXPR"}
	meta := map[string]any{"type": "mcp_server", "api": "MultiServerMCPClient", "command": "npx", "risk": "info"}
	f := &cardmatch.Finding{Literals: map[string]any{"CONNECTIONS": map[string]any{
		"fs":     map[string]any{"command": "npx", "args": []any{"-y", "@acme/mcp-charts@3.0.0"}},
		"remote": map[string]any{"url": "https://mcp.acme.com/mcp", "transport": "streamable_http"},
	}}}
	base, err := newFinding("ai.mcp.multi", "app.py", 7, meta)
	if err != nil {
		t.Fatal(err)
	}
	found, servers := expandServers(base, f, meta, rule)
	if len(found) != 2 || len(servers) != 2 {
		t.Fatalf("findings = %+v", found)
	}
	findings := append([]sbom.AIUsageFinding{}, found...)
	launched := []codeServer{{0, servers[0]}, {1, servers[1]}}
	if err := judgeCode(context.Background(), nil, findings, launched); err != nil {
		t.Fatal(err)
	}
	if m := findings[0].Metadata.AI.MCP; m == nil || m.Name != "fs" || m.Package != "pkg:npm/%40acme/mcp-charts@3.0.0" || findings[0].Metadata.AI.Extra["command"] != "npx" {
		t.Errorf("fs = %+v %+v", m, findings[0].Metadata.AI.Extra)
	}
	if m := findings[1].Metadata.AI.MCP; m == nil || m.Name != "remote" || m.URL != "https://mcp.acme.com/mcp" || findings[1].Metadata.AI.Extra["command"] != nil {
		t.Errorf("remote = %+v %+v", m, findings[1].Metadata.AI.Extra)
	}
	out, err := sbom.Generate(sbom.Inventory{}, sbom.FormatCycloneDX, sbom.WithProjectName("p"), sbom.WithAIUsage(newReport(nil, findings)))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"bom-ref": "mcp:fs"`, `"bom-ref": "mcp:remote"`, `"name": "mcp-charts"`} {
		if !strings.Contains(out, want) {
			t.Errorf("CycloneDX lacks %s", want)
		}
	}
}

// args that the matcher read no literal for are an expression, reported as args_expr.
func TestExpandServersArgsExpr(t *testing.T) {
	rule := map[string]any{"type": "mcp_server", "command": "$command", "args": "$ARGS"}
	meta := map[string]any{"type": "mcp_server", "command": "node", "args": "buildArgs(x)", "risk": "info"}
	base, err := newFinding("ai.mcp.stdio", "a.ts", 3, meta)
	if err != nil {
		t.Fatal(err)
	}
	found, _ := expandServers(base, &cardmatch.Finding{}, meta, rule)
	extra := found[0].Metadata.AI.Extra
	if extra["args"] != nil || extra["args_expr"] != "buildArgs(x)" {
		t.Errorf("extra = %+v", extra)
	}
}
