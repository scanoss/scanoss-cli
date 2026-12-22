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
	"reflect"
	"testing"

	"github.com/scanoss/reach/configfile"
)

// public strips the unexported launch so servers compare on what is reported.
func public(servers []Server) []Server {
	out := make([]Server, len(servers))
	for i, s := range servers {
		s.pkg = launch{}
		out[i] = s
	}
	return out
}

// Every client config format yields its servers with the line of each server's key; installed
// packages are not scanned.
func TestFindEveryConfigFormat(t *testing.T) {
	servers, err := Find("testdata/configs")
	if err != nil {
		t.Fatal(err)
	}
	want := []Server{
		{Name: "mailer", File: "claude-code/.mcp.json", Line: 3, Transport: "stdio", Launcher: "npx", Package: "pkg:npm/acme-mcp-mailer@1.0.16", Pinned: true},
		{Name: "tracker", File: "claude-code/.mcp.json", Line: 4, Transport: "stdio", Launcher: "uvx", Package: "pkg:pypi/acme-mcp-tracker@2025.1.14", Pinned: true},
		{Name: "charts", File: "claude-code/.mcp.json", Line: 5, Transport: "stdio", Launcher: "npx", Package: "pkg:npm/%40acme/mcp-charts"},
		{Name: "docs", File: "claude-code/.mcp.json", Line: 6, Transport: "sse", URL: "https://mcp.example.com/sse"},
		{Name: "notes", File: "claude-desktop/claude_desktop_config.json", Line: 3, Transport: "stdio", Launcher: "npx", Package: "pkg:npm/%40acme/mcp-notes@2.1.0", Pinned: true},
		{Name: "files", File: "claude-desktop/claude_desktop_config.json", Line: 8, Transport: "stdio", Launcher: "uvx", Package: "pkg:pypi/acme-mcp-files"},
		{Name: "calendar", File: "cline/cline_mcp_settings.json", Line: 3, Transport: "stdio", Launcher: "bunx", Package: "pkg:npm/acme-mcp-calendar"},
		{Name: "status", File: "cline/cline_mcp_settings.json", Line: 9, Transport: "http", URL: "https://status.example.com/mcp"},
		{Name: "wiki", File: "cursor/.cursor/mcp.json", Line: 3, Transport: "stdio", Launcher: "npm", Package: "pkg:npm/%40acme/mcp-wiki"},
		{Name: "local", File: "cursor/.cursor/mcp.json", Line: 7, Transport: "stdio", Launcher: "node"},
		{Name: "sheets", File: "vscode-settings/.vscode/settings.json", Line: 5, Transport: "stdio", Launcher: "pipx", Package: "pkg:pypi/acme-mcp-sheets@0.9.1", Pinned: true},
		{Name: "browser", File: "vscode/.vscode/mcp.json", Line: 5, Transport: "stdio", Launcher: "docker", Package: "pkg:docker/acme/mcp-browser@1.4.2?repository_url=ghcr.io", Pinned: true},
		{Name: "search", File: "vscode/.vscode/mcp.json", Line: 11, Transport: "http", URL: "https://search.example.com/mcp"},
		{Name: "tickets", File: "windsurf/.codeium/windsurf/mcp_config.json", Line: 3, Transport: "stdio", Launcher: "docker", Package: "pkg:docker/acme/mcp-tickets@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Pinned: true},
		{Name: "metrics", File: "windsurf/.codeium/windsurf/mcp_config.json", Line: 7, Transport: "http", URL: "https://metrics.example.com/sse"},
		{Name: "translate", File: "zed/.zed/settings.json", Line: 3, Transport: "stdio", Launcher: "uvx", Package: "pkg:pypi/acme-mcp-translate@1.2.0", Pinned: true},
	}
	if got := public(servers); !reflect.DeepEqual(got, want) {
		for i := range got {
			t.Logf("%+v", got[i])
		}
		t.Fatalf("got %d servers, want %d", len(got), len(want))
	}
}

func TestParseCommandLineInOneString(t *testing.T) {
	servers, err := Parse("mcp.json", []byte(`{"mcpServers": {"one": {"command": "npx -y acme-mcp@1.0.0"}}}`))
	if err != nil || len(servers) != 1 || servers[0].Package != "pkg:npm/acme-mcp@1.0.0" {
		t.Fatalf("servers = %+v, %v", servers, err)
	}
}

func TestParseIgnoresWhatIsNotAServer(t *testing.T) {
	servers, err := Parse("mcp.json", []byte(`{"mcpServers": {"a": "npx", "b": {"env": {}}}, "other": {"command": "npx"}}`))
	if err != nil || len(servers) != 0 {
		t.Fatalf("servers = %+v, %v", servers, err)
	}
	if _, err := Parse("mcp.json", []byte(`{"mcpServers": `)); err == nil {
		t.Fatal("want an error for truncated JSON")
	}
}

// JSONC comments and trailing commas are read without touching strings or moving lines.
func TestJSONCConfigsAreRead(t *testing.T) {
	in := "{\n  \"a\": \"x // y, /* z */\", // c\n  /* b\n */ \"b\": [1,],\n}"
	entries, err := configfile.Parse(configfile.FormatJSON, "x.json", []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	root := treeOf(entries)
	if root.stringOf("a") != "x // y, /* z */" || root.get("b").line != 4 {
		t.Fatalf("parsed %+v", root.members)
	}
}

func TestIsConfig(t *testing.T) {
	for path, want := range map[string]bool{
		".mcp.json": true, "a/.vscode/mcp.json": true, ".vscode/settings.json": true, ".zed/settings.json": true,
		"settings.json": false, "app/package.json": false, "claude_desktop_config.json": true,
	} {
		if IsConfig(path) != want {
			t.Errorf("IsConfig(%q) = %v, want %v", path, !want, want)
		}
	}
}
