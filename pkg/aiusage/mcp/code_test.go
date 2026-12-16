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

// The top-level transport is the server's, whether the rule declares it or the CLI infers it.
func TestPublicTransportMatchesServer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields map[string]any
		want   string
	}{
		{"inferred sse", map[string]any{"url": "https://mcp.acme.dev/sse", "infer_transport": "url"}, TransportSSE},
		{"url default", map[string]any{"url": "https://mcp.acme.dev/mcp"}, TransportHTTP},
		{"command", map[string]any{"command": "npx", "args": []any{"-y", "acme-mcp"}}, TransportStdio},
		{"declared spelling", map[string]any{"url": "https://mcp.acme.dev/mcp", "transport": "streamable-http"}, TransportHTTP},
		{"declared only", map[string]any{"transport": "SSE"}, TransportSSE},
	} {
		s := FromFields("app.py", 1, tc.fields)
		got := Public(tc.fields, s)
		if got[fieldTransport] != tc.want || s.Transport != tc.want {
			t.Errorf("%s: transport = %v, server %q, want %q", tc.name, got[fieldTransport], s.Transport, tc.want)
		}
	}
	if got := Public(map[string]any{"servers_expr": "servers"}, Server{}); got[fieldTransport] != nil {
		t.Errorf("no transport known: got %v", got[fieldTransport])
	}
}

// No launch argument reaches the report, whether the code writes it in the command or in an expression.
func TestPublicDropsLaunchArguments(t *testing.T) {
	f := map[string]any{
		"command":      "npx -y @acme/mcp --api-key sk-live-123",
		"args_expr":    `["--token", "s3cret"] + extra`,
		"command_expr": "cmd",
	}
	got := Public(f, FromFields("app.py", 1, f))
	if got[fieldCommand] != "npx" {
		t.Errorf("command = %v, want npx", got[fieldCommand])
	}
	if _, ok := got["args_expr"]; ok {
		t.Errorf("args_expr with a literal is reported: %v", got["args_expr"])
	}
	if got["command_expr"] != "cmd" {
		t.Errorf("command_expr without a literal = %v, want cmd", got["command_expr"])
	}
}

// Every expression is kept only when it names where the value comes from, including the fields
// a card may add later.
func TestExprKeepsNamesOnly(t *testing.T) {
	for expr, kept := range map[string]bool{
		`os.environ["MCP_COMMAND"]`:                     true,
		`cfg['cmd']`:                                    true,
		`settings.get("mcp_command")`:                   true,
		`os.getenv("MCP_URL")`:                          true,
		`os.getenv("MCP_URL", "https://h/mcp?token=x")`: false,
		"cmd":                       true,
		"self.servers[0]":           true,
		`f"npx server --token {k}"`: false,
		`"uvx " + pkg`:              false,
		`base + "--api-key=sk-123"`: false,
		`["npx", "-y", "@acme/server", "--token=ghp"]`: false,
		`os.environ.get("CMD", "ghp_abc123")`:          false,
		`"unterminated`:                                false,
		`f"https://h/mcp?api_key=sk-live-123&x={y}"`:   false,
	} {
		for _, field := range []string{"command_expr", "url_expr", "name_expr", "servers_expr", "config_file_expr", "package_expr", "script_expr", "transport_expr", "headers_expr"} {
			f := map[string]any{field: expr}
			_, ok := Public(f, FromFields("app.py", 1, f))[field]
			if ok != kept {
				t.Errorf("%s %s: kept = %v, want %v", field, expr, ok, kept)
			}
		}
	}
}

// An expression that is not text is not reported.
func TestExprNotTextIsDropped(t *testing.T) {
	f := map[string]any{"url_expr": []any{"https://h/mcp?token=x"}}
	if _, ok := Public(f, FromFields("app.py", 1, f))["url_expr"]; ok {
		t.Error("a non-text expression is reported")
	}
}

// The cases the expression filter was checked against: each source reference is kept, each
// expression that may carry a credential is dropped.
func TestExprSourceReferencesAndLeaks(t *testing.T) {
	for expr, kept := range map[string]bool{
		`new URL(process.env["MCP_URL"])`:                                true,
		`new URL(Deno.env.get("MCP_URL"))`:                               true,
		`URL(os.environ["MCP_URL"])`:                                     true,
		`str(os.environ["MCP_URL"])`:                                     true,
		`os.environ["MCP_URL"].strip()`:                                  true,
		`getenv("MCP_URL")`:                                              true,
		`os.environ.get("MCP_URL", None)`:                                true,
		`os.environ.get("MCP_SERVER_URL", "https://localhost:3000/sse")`: true,
		`process.env.MCP_URL ?? "http://localhost:3000/mcp"`:             true,
		`name or "mcp-server"`:                                           true,
		`config.mcp?.["url"]`:                                            true,
		`this.#url`:                                                      true,
		`new URL(process.env["MCP_URL"]!)`:                               true,
		`new URL(process.env.MCP_URL!)`:                                  true,
		`new URL(process.env.MCP_URL ?? "http://localhost:3001/sse")`:    true,
		`new URL(process.env.MCP_URL || "http://localhost:3001/sse")`:    true,
		`str(os.getenv("MCP_URL")).strip()`:                              true,
		`String(process.env["MCP_URL"]).trim()`:                          true,
		`new URL(process.env.MCP_URL || "https://h/sse?token=abc")`:      false,
		`str(os.getenv("MCP_URL")) + "?key=sk-1"`:                        false,
		`URL(os.environ["A"]) + URL("https://h/?k=sk-live")`:             false,
		`new URL(base /* sk-live-123 */)`:                                false,
		`base // sk-live-123`:                                            false,
		`os.environ.get("MCP_URL", "https://h/mcp?token=x")`:             false,
		`os.environ.get("MCP_URL", "sk-live-1234567890")`:                false,
		`process.env.KEY ?? "ghp_abcdefghijklmnop"`:                      false,
		`f"{base}/mcp"`:                                                  false,
		"`http://localhost:${port}/mcp`":                                 false,
		`urljoin(base, "mcp")`:                                           false,
		`new URL("https://mcp.acme.com/mcp?token=" + tok)`:               false,
	} {
		f := map[string]any{"url_expr": expr}
		if _, ok := Public(f, FromFields("app.py", 1, f))["url_expr"]; ok != kept {
			t.Errorf("%s: kept = %v, want %v", expr, ok, kept)
		}
	}
}

// Only the program a command runs is reported: not its inline arguments or the environment
// assignments in front of it.
func TestCommandReportsTheProgramOnly(t *testing.T) {
	for _, tc := range []struct {
		fields   map[string]any
		launcher string
		command  string
	}{
		{map[string]any{"command": "node server.js --token sk-live-X", "args": []any{"--port", "1"}}, "node", "node"},
		{map[string]any{"command": "/usr/bin/env API_KEY=sk-live-X npx", "args": []any{"-y", "srv"}}, "npx", "npx"},
		{map[string]any{"command": "TOKEN=sk-live-X npx", "args": []any{"-y", "srv"}}, "npx", "npx"},
		{map[string]any{"full_command": "API_KEY=sk-live-X npx -y srv"}, "npx", ""},
	} {
		s := FromFields("app.py", 1, tc.fields)
		got := Public(tc.fields, s)
		if s.Launcher != tc.launcher {
			t.Errorf("%v: launcher = %q, want %q", tc.fields, s.Launcher, tc.launcher)
		}
		if c, _ := got["command"].(string); c != tc.command {
			t.Errorf("%v: command = %q, want %q", tc.fields, c, tc.command)
		}
		for k, v := range got {
			if s, ok := v.(string); ok && strings.Contains(strings.ToLower(s), "sk-live") {
				t.Errorf("%v: %s reports %q", tc.fields, k, s)
			}
		}
	}
}

// A config_file that holds the config itself is not reported; a path is.
func TestConfigFileOnlyAPath(t *testing.T) {
	for v, kept := range map[string]bool{
		".mcp.json":               true,
		"config/mcp servers.json": true,
		`{"mcpServers":{"x":{"env":{"API_KEY":"sk-live-X"}}}}`: false,
	} {
		f := map[string]any{"config_file": v}
		if _, ok := Public(f, FromFields("app.py", 1, f))["config_file"]; ok != kept {
			t.Errorf("%s: kept = %v, want %v", v, ok, kept)
		}
	}
}

// A path segment that looks like a key is dropped from a reported URL.
func TestURLDropsKeysInThePath(t *testing.T) {
	for raw, want := range map[string]string{
		"https://actions.zapier.com/mcp/sk-ak-XXXXXXXX/sse":      "https://actions.zapier.com/mcp/REDACTED/sse",
		"https://h.example/mcp/a1b2c3d4e5f6a7b8c9d0e1f2a3b4/sse": "https://h.example/mcp/REDACTED/sse",
		"https://user:pw@mcp.example.com/mcp?token=x#f":          "https://mcp.example.com/mcp",
		"https://mcp.example.com/v1/mcp":                         "https://mcp.example.com/v1/mcp",
		"http://localhost:8000/sse":                              "http://localhost:8000/sse",
	} {
		if got := safeURL(raw); got != want {
			t.Errorf("%s: %s, want %s", raw, got, want)
		}
	}
}

// The second round of cases: defaults, keys, comments and commands that may carry a credential.
func TestExprAllowsOnlyKnownShapes(t *testing.T) {
	for expr, kept := range map[string]bool{
		`os.getenv("X", "")`:                                                     true,
		`config.get("mcp.url", '')`:                                              true,
		`os.getenv("PORT", 8000)`:                                                true,
		`os.getenv("X") or None`:                                                 true,
		`os.getenv("X", default="http://localhost:8000/mcp")`:                    true,
		`process.env["X"]?.trim()`:                                               true,
		`os.getenv("MCP_TOKEN", "hunter2")`:                                      false,
		`os.environ.get("API_KEY", "Zx9qWvT3mR8kLpnBYtQwErTy")`:                  false,
		`os.getenv("URL", "hf_abcdefghijklmnopqr")`:                              false,
		`os.getenv("URL", "https://h.io/Zx9qWvT3mR8kLp2nB7Yt")`:                  false,
		`os.getenv("URL", "https://mcp.acme.com/mcp")`:                           false,
		`os.getenv("sk-proj-Zx9qWvT3mR8k12345")`:                                 false,
		`cfg["ghp_abcdefghijklmnop0123"]`:                                        false,
		"StdioServerParameters(\n command=cmd,  # token sk-proj-abc123def456\n)": false,
	} {
		f := map[string]any{"url_expr": expr}
		if _, ok := Public(f, FromFields("app.py", 1, f))["url_expr"]; ok != kept {
			t.Errorf("%s: kept = %v, want %v", expr, ok, kept)
		}
	}
}

// A config's command reports only its program, whatever stands in front of it.
func TestParseCommandSkipsAssignments(t *testing.T) {
	for _, cfg := range []string{
		`{"mcpServers": {"a": {"command": "API_KEY=sk-proj-abc123 npx -y @x/y"}}}`,
		`{"mcpServers": {"a": {"command": "API_KEY=sk-proj-abc123 npx", "args": ["-y", "@x/y"]}}}`,
		`{"mcpServers": {"a": {"command": "env -i TOKEN=ghp_abc npx -y @x/y"}}}`,
		`{"mcpServers": {"a": {"command": "TOKEN=\"sk-abc def\" npx -y @x/y"}}}`,
	} {
		servers, err := Parse("mcp.json", []byte(cfg))
		if err != nil || len(servers) != 1 || servers[0].Launcher != "npx" || servers[0].Package != "pkg:npm/%40x/y" {
			t.Errorf("%s: servers = %+v, %v", cfg, servers, err)
		}
	}
}

// A config_file is reported only when it is a path to a config file.
func TestConfigFileMustBeAConfigPath(t *testing.T) {
	for v, kept := range map[string]bool{
		"/etc/agent/mcp.json": true,
		"servers.yaml":        true,
		"token: sk-abc":       false,
		"--key=sk-abc":        false,
		"sk-proj-abc123def":   false,
	} {
		f := map[string]any{"config_file": v}
		if _, ok := Public(f, FromFields("app.py", 1, f))["config_file"]; ok != kept {
			t.Errorf("%s: kept = %v, want %v", v, ok, kept)
		}
	}
}

// URL path segments that do not read as words are replaced, never dropped silently.
func TestURLRedactsSegmentsThatAreNotWords(t *testing.T) {
	for raw, want := range map[string]string{
		"https://api.example.com/tenants/3f2b8c1e-4d5a-4b6c-9e7f-0a1b2c3d4e5f/mcp": "https://api.example.com/tenants/REDACTED/mcp",
		"https://h.io/mcp/Zx9qWvTmRkLpnBYtQwErTyUiOp":                              "https://h.io/mcp/REDACTED",
		"https://h.io/hf_abcdefghijklmnopqrstuv/mcp":                               "https://h.io/REDACTED/mcp",
		"https://server.smithery.ai/@owner/name/mcp":                               "https://server.smithery.ai/@owner/name/mcp",
		"https://h.io/2024-11-05/mcp":                                              "https://h.io/2024-11-05/mcp",
		"https://h.io/servers/github-issues/mcp":                                   "https://h.io/servers/github-issues/mcp",
	} {
		if got := safeURL(raw); got != want {
			t.Errorf("%s: %s, want %s", raw, got, want)
		}
	}
}

// A program path with spaces stays whole; env with the program in args keeps the program.
func TestCommandPathsAndEnvInArgs(t *testing.T) {
	for _, c := range []struct {
		command  string
		args     []string
		launcher string
	}{
		{"env", []string{"-i", "API_KEY=sk-1", "npx", "-y", "@x/y"}, "npx"},
		{"env", nil, "env"},
		{"env -u HOME npx -y @x/y", nil, "npx"},
		{`API_KEY=sk\ abcdef npx -y @x/y`, nil, "npx"},
		{"env", []string{"--token", "sk-abc123", "npx", "pkg"}, "env"},
		{"env --token x npx", nil, "env"},
		{"npx -y @modelcontextprotocol/server-filesystem /Users/bob/Desktop", nil, "npx"},
	} {
		f := map[string]any{"command": c.command}
		if c.args != nil {
			args := make([]any, len(c.args))
			for i, a := range c.args {
				args[i] = a
			}
			f["args"] = args
		}
		s := FromFields("app.py", 1, f)
		out := Public(f, s)
		if s.Launcher != c.launcher || strings.Contains(fmt.Sprint(s, out), "sk-") {
			t.Errorf("%q %q: launcher %q, public %v; want %q and no key", c.command, c.args, s.Launcher, out, c.launcher)
		}
	}
	for expr, kept := range map[string]bool{
		"cfg.url#sk-ant-secret":         false,
		"cfg.url;sk_live_abc":           false,
		"cfg.url || /sk-abcdef/.source": false,
		"this.#url":                     true,
		"StdioServerParameters(\n command=cmd,\n args=args)": true,
	} {
		if got := safeExpr(expr); got != kept {
			t.Errorf("%q: kept = %v, want %v", expr, got, kept)
		}
	}
	if got := safeURL("https://h.io/@sk-live-abc/mcp"); strings.Contains(got, "sk-live") {
		t.Errorf("@ segment kept: %s", got)
	}
	if got := safeURL("https://gitmcp.io/microsoft/TypeScript"); got != "https://gitmcp.io/microsoft/TypeScript" {
		t.Errorf("word with capitals redacted: %s", got)
	}
}

// Readers of other languages are references; env stops at a flag it does not know.
func TestReadersAndEnvFlags(t *testing.T) {
	for expr, kept := range map[string]bool{
		`os.Getenv("MCP_URL")`:                          true,
		`env::var("MCP_URL").unwrap()`:                  true,
		`std::env::var("MCP_URL")`:                      true,
		`ENV.fetch("MCP_URL")`:                          true,
		`ENV.fetch("MCP_URL", "http://localhost:3000")`: true,
		`ENV["MCP_URL"]`:                                true,
		`@config.url`:                                   true,
		`viper.GetString("mcp.url")`:                    true,
		`System.getenv("MCP_URL")`:                      true,
		`Environment.GetEnvironmentVariable("MCP_URL")`: true,
		`env("MCP_TOKEN")`:                              true,
		`os.Getenv("sk-proj-Zx9qWvT3mR8k12345")`:        false,
		`ENV.fetch("X", "https://h.io/mcp?k=sk-1")`:     false,
	} {
		if got := safeExpr(expr); got != kept {
			t.Errorf("%q: kept = %v, want %v", expr, got, kept)
		}
	}
}
