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

// URLs as real configs write them: only the path words in pathWords are shown, any other
// segment is hidden.
var urlCases = map[string]string{
	"https://mcp.zapier.com/api/mcp/s/Zx9Qk2Lm8Np4Rt6Vw1Yb3Cd5PLANTED12/mcp":            "https://mcp.zapier.com/api/mcp/***/***/mcp",
	"https://mcp.zapier.com/api/mcp/s/tendex-mcp-PLANTED/mcp":                           "https://mcp.zapier.com/api/mcp/***/***/mcp",
	"https://mcp.composio.dev/composio/server/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0/mcp": "https://mcp.composio.dev/***/***/***/mcp",
	"https://mcp.example.io/sse?api_key=sk-PLANTED0013":                                 "https://mcp.example.io/sse",
	"https://bob:PLANTED0014@mcp.example.io/mcp":                                        "https://mcp.example.io/mcp",
	"https://api.githubcopilot.com/mcp/":                                                "https://api.githubcopilot.com/mcp/",
	"https://mcp.linear.app/sse":                                                        "https://mcp.linear.app/sse",
	"https://gitmcp.io/openai/codex":                                                    "https://gitmcp.io/***/***",
	"http://localhost:3001/sse":                                                         "http://localhost:3001/sse",
	"https://mcp.example.io/v1/MCP":                                                     "https://mcp.example.io/v1/MCP",
	"https://mcp.example.io":                                                            "https://mcp.example.io",
}

func TestURLCases(t *testing.T) {
	for raw, want := range urlCases {
		if got := safeURL(raw); got != want {
			t.Errorf("%s: %s, want %s", raw, got, want)
		}
	}
}

// Client configs in the shapes real projects commit them. Written for these tests; names are
// generic and every credential is marked PLANTED.
var configCases = []struct {
	name, json, launcher, pkg, url string
}{
	{"npx scoped package", `{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/bob/Desktop"]}}}`, "npx", "pkg:npm/%40modelcontextprotocol/server-filesystem", ""},
	{"env block with a token", `{"mcpServers": {"gh": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_PLANTED0101"}}}}`, "npx", "pkg:npm/%40modelcontextprotocol/server-github", ""},
	{"database URL in env", `{"mcpServers": {"db": {"command": "node", "args": ["C:/tools/db-mcp/index.js"], "env": {"DATABASE_URL": "postgres://bob:PLANTED0102@db.acme.dev/app"}}}}`, "node", "", ""},
	{"whole command line", `{"mcpServers": {"pw": {"command": "npx @playwright/mcp@latest"}}}`, "npx", "pkg:npm/%40playwright/mcp", ""},
	{"command line with empty args", `{"mcpServers": {"pw": {"command": "npx @playwright/mcp@latest", "args": []}}}`, "npx", "pkg:npm/%40playwright/mcp", ""},
	{"uvx package", `{"mcpServers": {"fetch": {"command": "uvx", "args": ["mcp-server-fetch"]}}}`, "uvx", "pkg:pypi/mcp-server-fetch", ""},
	{"uvx with --from", `{"mcpServers": {"git": {"command": "uvx", "args": ["--from", "mcp-server-git", "mcp-server-git", "--repository", "/Users/bob/repo"]}}}`, "uvx", "pkg:pypi/mcp-server-git", ""},
	{"pipx run pinned", `{"mcpServers": {"t": {"command": "pipx", "args": ["run", "mcp-server-time==1.2.0", "serve"]}}}`, "pipx", "pkg:pypi/mcp-server-time@1.2.0", ""},
	{"uv run a script", `{"mcpServers": {"s": {"command": "uv", "args": ["--directory", "/Users/bob/srv", "run", "server.py"]}}}`, "uv", "", ""},
	{"docker with env names", `{"mcpServers": {"gh": {"command": "docker", "args": ["run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "ghcr.io/github/github-mcp-server"]}}}`, "docker", "pkg:docker/github/github-mcp-server?repository_url=ghcr.io", ""},
	{"docker with a value in -e", `{"mcpServers": {"lc": {"command": "docker", "args": ["run", "-i", "--rm", "-e", "SESSION=PLANTED0103", "acme/leet-mcp"]}}}`, "docker", "pkg:docker/acme/leet-mcp", ""},
	{"Windows cmd /c", `{"mcpServers": {"x": {"command": "cmd", "args": ["/c", "npx", "-y", "@acme/mcp-notes"]}}}`, "cmd", "", ""},
	{"Windows npx.cmd path", `{"mcpServers": {"x": {"command": "C:\\Program Files\\nodejs\\npx.cmd", "args": ["-y", "@acme/mcp-notes"]}}}`, "npx", "pkg:npm/%40acme/mcp-notes", ""},
	{"env as the command", `{"mcpServers": {"tv": {"command": "env", "args": ["TAVILY_API_KEY=tvly-PLANTED0104", "npx", "-y", "tavily-mcp@0.1.3"]}}}`, "npx", "pkg:npm/tavily-mcp@0.1.3", ""},
	{"token in front of the command", `{"mcpServers": {"b": {"command": "BRAVE_API_KEY=PLANTED0105 npx", "args": ["-y", "@modelcontextprotocol/server-brave-search"]}}}`, "npx", "pkg:npm/%40modelcontextprotocol/server-brave-search", ""},
	{"key passed as an argument", `{"mcpServers": {"s": {"command": "npx", "args": ["-y", "@smithery/cli@latest", "run", "@acme/notes", "--key", "00000000-PLANTED-0106"]}}}`, "npx", "pkg:npm/%40smithery/cli", ""},
	{"mcp-remote proxy", `{"mcpServers": {"l": {"command": "npx", "args": ["-y", "mcp-remote", "https://mcp.linear.app/sse"]}}}`, "npx", "pkg:npm/mcp-remote", ""},
	{"remote with a bearer header", `{"mcpServers": {"r": {"type": "http", "url": "https://mcp.acme.dev/mcp", "headers": {"Authorization": "Bearer sk-PLANTED0107"}}}}`, "", "", "https://mcp.acme.dev/mcp"},
	{"key in the URL path", `{"mcpServers": {"z": {"url": "https://mcp.zapier.com/api/mcp/s/PLANTED0108Zx9Qk2Lm8Np4==/mcp"}}}`, "", "", "https://mcp.zapier.com/api/mcp/***/***/mcp"},
	{"tenant id in the URL path", `{"mcpServers": {"c": {"url": "https://mcp.composio.dev/composio/server/00000000-PLANTED-0109/mcp"}}}`, "", "", "https://mcp.composio.dev/***/***/***/mcp"},
	{"key in the query", `{"mcpServers": {"q": {"url": "https://mcp.acme.dev/sse?token=PLANTED0110&agent=docs"}}}`, "", "", "https://mcp.acme.dev/sse"},
	{"variable reference in the query", `{"mcpServers": {"q": {"url": "https://mcp.acme.dev/mcp?token=${ACME_TOKEN}"}}}`, "", "", "https://mcp.acme.dev/mcp"},
	{"Windsurf serverUrl", `{"mcpServers": {"w": {"serverUrl": "https://docs.mcp.cloudflare.com/sse"}}}`, "", "", "https://docs.mcp.cloudflare.com/sse"},
	{"VS Code servers", `{"servers": {"gh": {"type": "http", "url": "https://api.githubcopilot.com/mcp/", "headers": {"Authorization": "Bearer ${input:token}"}}}}`, "", "", "https://api.githubcopilot.com/mcp/"},
	{"Zed context_servers", `{"context_servers": {"n": {"command": {"path": "uvx", "args": ["mcp-server-fetch"]}}}}`, "uvx", "pkg:pypi/mcp-server-fetch", ""},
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
