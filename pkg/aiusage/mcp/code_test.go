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

import "testing"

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
