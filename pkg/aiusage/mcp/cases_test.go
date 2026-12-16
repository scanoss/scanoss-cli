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

package mcp

import (
	"fmt"
	"strings"
	"testing"
)

// The shapes MCP servers take in real projects. Each case says what is reported; no value
// marked PLANTED may ever reach the output.
var launchCases = []struct {
	name     string
	fields   map[string]any
	launcher string
	pkg      string
}{
	{"uvx package", map[string]any{"command": "uvx", "args": []any{"mcp-server-fetch"}}, "uvx", "pkg:pypi/mcp-server-fetch"},
	{"uvx with options", map[string]any{"command": "uvx", "args": []any{"--from", "mcp-server-git", "mcp-server-git", "--repository", "/Users/bob/repo"}}, "uvx", "pkg:pypi/mcp-server-git"},
	{"npx scoped package", map[string]any{"command": "npx", "args": []any{"-y", "@modelcontextprotocol/server-filesystem", "/Users/bob/Desktop"}}, "npx", "pkg:npm/%40modelcontextprotocol/server-filesystem"},
	{"npx pinned", map[string]any{"command": "npx", "args": []any{"-y", "@playwright/mcp@0.0.29"}}, "npx", "pkg:npm/%40playwright/mcp@0.0.29"},
	{"pipx run", map[string]any{"command": "pipx", "args": []any{"run", "mcp-server-time", "--local-timezone", "Europe/Madrid"}}, "pipx", "pkg:pypi/mcp-server-time"},
	{"whole command line", map[string]any{"command": "npx -y @modelcontextprotocol/server-filesystem /Users/bob/Desktop"}, "npx", "pkg:npm/%40modelcontextprotocol/server-filesystem"},
	{"python script", map[string]any{"command": "python", "args": []any{"server.py"}}, "python", ""},
	{"uv run", map[string]any{"command": "uv", "args": []any{"run", "server.py"}}, "uv", ""},
	{"Windows npx.cmd", map[string]any{"command": `C:\Program Files\nodejs\npx.cmd`, "args": []any{"-y", "@modelcontextprotocol/server-github"}}, "npx", "pkg:npm/%40modelcontextprotocol/server-github"},
	{"token assigned in front", map[string]any{"command": "GITHUB_TOKEN=ghp_PLANTED0001 npx", "args": []any{"-y", "@modelcontextprotocol/server-github"}}, "npx", "pkg:npm/%40modelcontextprotocol/server-github"},
	{"token in a whole line", map[string]any{"full_command": "API_KEY=sk-PLANTED0002 npx -y @modelcontextprotocol/server-brave-search"}, "npx", "pkg:npm/%40modelcontextprotocol/server-brave-search"},
	{"env with assignments", map[string]any{"command": "env", "args": []any{"-i", "API_KEY=sk-PLANTED0003", "npx", "-y", "@modelcontextprotocol/server-github"}}, "npx", "pkg:npm/%40modelcontextprotocol/server-github"},
	{"env with an unknown flag", map[string]any{"command": "env", "args": []any{"--token", "sk-PLANTED0004", "npx", "pkg"}}, "env", ""},
	{"quoted assignment", map[string]any{"command": `TOKEN="sk-PLANTED0005 more" npx`, "args": []any{"-y", "pkg"}}, "npx", "pkg:npm/pkg"},
	{"token after the program", map[string]any{"command": "node server.js --token sk-PLANTED0006", "args": []any{"--port", "1"}}, "node", ""},
}

func TestLaunchCases(t *testing.T) {
	for _, c := range launchCases {
		s := FromFields("app.py", 1, c.fields)
		pkg := s.Package
		out := Public(c.fields, s)
		if s.Launcher != c.launcher || pkg != c.pkg {
			t.Errorf("%s: launcher %q package %q, want %q %q", c.name, s.Launcher, pkg, c.launcher, c.pkg)
		}
		if got := fmt.Sprint(s.Launcher, s.Package, s.URL, out); strings.Contains(got, "PLANTED") {
			t.Errorf("%s: reports %s", c.name, got)
		}
	}
}

// Expressions as real projects write them: kept when they only say where a value comes from.
var exprCases = []struct {
	expr string
	kept bool
}{
	{`os.getenv("MCP_SERVER_URL")`, true},
	{`os.environ["MCP_URL"]`, true},
	{`os.environ.get("MCP_SERVER_URL", "http://localhost:3000/sse")`, true},
	{`settings.mcp_url`, true},
	{`self.server_url`, true},
	{`process.env.MCP_SERVER_URL`, true},
	{`new URL(process.env.MCP_SERVER_URL!)`, true},
	{`new URL(process.env.MCP_URL ?? "http://localhost:3001/mcp")`, true},
	{`new URL(serverUrl)`, true},
	{`str(os.getenv("MCP_URL")).strip()`, true},
	{`new URL(process.env.STITCH_MCP_URL ?? 'https://stitch.googleapis.com/mcp')`, false},
	{"new URL(`${base}/mcp`)", false},
	{`f"https://mcp.composio.dev/composio/server/{composio_gmail_id}?user_id={composio_user_id}"`, false},
	{`os.getenv("MCP_URL", "https://mcp.example.io/mcp?api_key=sk-PLANTED0007")`, false},
	{`process.env.MCP_URL || "https://h.io/sse?token=PLANTED0008"`, false},
	{`os.environ.get("GITHUB_TOKEN", "ghp_PLANTED0009")`, false},
	{`os.getenv("sk-PLANTED0010abcdef1234")`, false},
	{`base_url  # sk-PLANTED0011`, false},
}

func TestExprCases(t *testing.T) {
	for _, c := range exprCases {
		f := map[string]any{"url_expr": c.expr}
		_, kept := Public(f, FromFields("app.py", 1, f))["url_expr"]
		if kept != c.kept {
			t.Errorf("%s: kept = %v, want %v", c.expr, kept, c.kept)
		}
	}
}

// URLs as real configs write them: only the scheme and host are reported.
var urlCases = map[string]string{
	"https://mcp.zapier.com/api/mcp/s/Zx9Qk2Lm8Np4Rt6Vw1Yb3Cd5PLANTED12/mcp":            "https://mcp.zapier.com",
	"https://mcp.composio.dev/composio/server/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0/mcp": "https://mcp.composio.dev",
	"https://mcp.example.io/sse?api_key=sk-PLANTED0013":                                 "https://mcp.example.io",
	"https://bob:PLANTED0014@mcp.example.io/mcp":                                        "https://mcp.example.io",
	"https://api.githubcopilot.com/mcp/":                                                "https://api.githubcopilot.com",
	"http://localhost:8000/mcp":                                                         "http://localhost:8000",
}

func TestURLCases(t *testing.T) {
	for raw, want := range urlCases {
		if got := safeURL(raw); got != want {
			t.Errorf("%s: %s, want %s", raw, got, want)
		}
	}
}

// Client configs as real projects commit them.
var configCases = []struct {
	name, json, launcher, pkg, url string
}{
	{"Claude Desktop filesystem", `{"mcpServers": {"filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/bob/Desktop"]}}}`, "npx", "pkg:npm/%40modelcontextprotocol/server-filesystem", ""},
	{"env block", `{"mcpServers": {"github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_PLANTED0015"}}}}`, "npx", "pkg:npm/%40modelcontextprotocol/server-github", ""},
	{"docker with env", `{"mcpServers": {"github": {"command": "docker", "args": ["run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "ghcr.io/github/github-mcp-server"]}}}`, "docker", "pkg:docker/github/github-mcp-server?repository_url=ghcr.io", ""},
	{"remote with headers", `{"mcpServers": {"remote": {"url": "https://mcp.example.io/mcp", "headers": {"Authorization": "Bearer sk-PLANTED0016"}}}}`, "", "", "https://mcp.example.io"},
	{"VS Code servers", `{"servers": {"github": {"type": "http", "url": "https://api.githubcopilot.com/mcp/"}}}`, "", "", "https://api.githubcopilot.com"},
	{"token in front of the command", `{"mcpServers": {"brave": {"command": "BRAVE_API_KEY=PLANTED0017 npx", "args": ["-y", "@modelcontextprotocol/server-brave-search"]}}}`, "npx", "pkg:npm/%40modelcontextprotocol/server-brave-search", ""},
	{"env then the program in args", `{"mcpServers": {"x": {"command": "env", "args": ["API_KEY=sk-PLANTED0018", "npx", "-y", "@x/y"]}}}`, "npx", "pkg:npm/%40x/y", ""},
}

func TestConfigCases(t *testing.T) {
	for _, c := range configCases {
		servers, err := Parse("mcp.json", []byte(c.json))
		if err != nil || len(servers) != 1 {
			t.Errorf("%s: servers = %+v, %v", c.name, servers, err)
			continue
		}
		s := servers[0]
		if s.Launcher != c.launcher || s.Package != c.pkg || s.URL != c.url {
			t.Errorf("%s: launcher %q package %q url %q, want %q %q %q", c.name, s.Launcher, s.Package, s.URL, c.launcher, c.pkg, c.url)
		}
		if strings.Contains(fmt.Sprintf("%+v", s), "PLANTED") {
			t.Errorf("%s: reports %+v", c.name, s)
		}
	}
}
