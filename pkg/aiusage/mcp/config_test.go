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
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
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

// Comments and trailing commas are read without touching strings or moving lines.
func TestParseReadsJSONC(t *testing.T) {
	in := "{\n  \"mcpServers\": { // c\n  /* b\n */ \"x // y, /* z */\": {\"command\": \"npx\", \"args\": [\"acme-mcp@1.0.0\",],},\n},\n}"
	servers, err := Parse("mcp.json", []byte(in))
	if err != nil || len(servers) != 1 {
		t.Fatalf("servers = %+v, %v", servers, err)
	}
	if s := servers[0]; s.Name != "x // y, /* z */" || s.Line != 4 || s.Package != "pkg:npm/acme-mcp@1.0.0" {
		t.Fatalf("server = %+v", s)
	}
}

// A config over the size limit is left out with a warning, not silently.
func TestFindWarnsOnOversizedConfig(t *testing.T) {
	root := t.TempDir()
	big := `{"mcpServers": {"a": {"command": "npx"}}, "pad": "` + strings.Repeat("x", 4<<20) + `"}`
	if err := os.WriteFile(filepath.Join(root, ".mcp.json"), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := captureLogs(t)
	servers, err := Find(root)
	if err != nil || len(servers) != 0 {
		t.Fatalf("servers = %+v, %v", servers, err)
	}
	if !strings.Contains(logs.String(), "mcp: config skipped") || !strings.Contains(logs.String(), ".mcp.json") {
		t.Fatalf("no warning logged: %q", logs.String())
	}
}

// Installed code is skipped, hidden client directories are not.
func TestFindSkipsInstalledCodeOnly(t *testing.T) {
	root := t.TempDir()
	cfg := []byte(`{"mcpServers": {"a": {"command": "npx"}}}`)
	for _, rel := range []string{".vscode/mcp.json", "node_modules/pkg/.mcp.json", ".git/mcp.json"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(rel)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, rel), cfg, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	servers, err := Find(root)
	if err != nil || len(servers) != 1 || servers[0].File != ".vscode/mcp.json" {
		t.Fatalf("servers = %+v, %v", servers, err)
	}
}

func TestIsConfig(t *testing.T) {
	for path, want := range map[string]bool{
		".mcp.json": true, "a/.vscode/mcp.json": true, ".vscode/settings.json": true, ".zed/settings.json": true,
		"settings.json": false, "app/package.json": false, "claude_desktop_config.json": true,
		"a/settings.json": false, "app/.mcp.json": true,
		// The OS separator works on every platform.
		filepath.Join("a", ".mcp.json"): true, filepath.Join("a", ".vscode", "settings.json"): true,
		// Only clean paths name a file: a trailing slash or an empty segment does not.
		".mcp.json/": false, ".vscode//settings.json": false,
	} {
		if IsConfig(path) != want {
			t.Errorf("IsConfig(%q) = %v, want %v", path, !want, want)
		}
	}
}

// A config given as the scanned path is read too.
func TestFindReadsAConfigGivenAsThePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".mcp.json")
	if err := os.WriteFile(path, []byte(`{"mcpServers": {"a": {"command": "npx"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	servers, err := Find(path)
	if err != nil || len(servers) != 1 || servers[0].File != ".mcp.json" {
		t.Fatalf("servers = %+v, %v", servers, err)
	}
}

// Duplicate keys keep the first, and a non-object root or an empty file declares no server.
func TestParseEdgeShapes(t *testing.T) {
	servers, err := Parse("mcp.json", []byte("{\"mcpServers\": {\n\"a\"\n:\n{\"command\": \"npx\"}}}"))
	if err != nil || len(servers) != 1 || servers[0].Line != 2 {
		t.Fatalf("a server is at its key's line: servers = %+v, %v", servers, err)
	}
	servers, err = Parse("mcp.json", []byte(`{"mcpServers": {"a": {"command": "npx"}}, "mcpServers": {"b": {"command": "uvx"}}}`))
	if err != nil || len(servers) != 1 || servers[0].Name != "a" {
		t.Fatalf("duplicate keys: servers = %+v, %v", servers, err)
	}
	for _, in := range []string{`[1, 2, 3]`, ``, "// nothing\n"} {
		if servers, err := Parse("mcp.json", []byte(in)); err != nil || len(servers) != 0 {
			t.Errorf("Parse(%q) = %+v, %v", in, servers, err)
		}
	}
}

// Only configs are warned about; an unreadable directory elsewhere is not.
func TestFindWarnsOnlyAboutConfigs(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory the test user cannot read")
	}
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	logs := captureLogs(t)
	if _, err := Find(root); err != nil {
		t.Fatal(err)
	}
	if logs.Len() != 0 {
		t.Fatalf("unexpected warning: %q", logs.String())
	}
}

// captureLogs sends the default logger to a buffer for the rest of the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &logs
}

// The scanned root is never skipped, even when it is named like a skipped directory.
func TestFindReadsARootNamedLikeASkippedDir(t *testing.T) {
	root := filepath.Join(t.TempDir(), "vendor")
	if err := os.MkdirAll(filepath.Join(root, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := []byte(`{"mcpServers": {"a": {"command": "npx"}}}`)
	for _, rel := range []string{".mcp.json", "node_modules/.mcp.json"} {
		if err := os.WriteFile(filepath.Join(root, rel), cfg, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	servers, err := Find(root)
	if err != nil || len(servers) != 1 || servers[0].File != ".mcp.json" {
		t.Fatalf("servers = %+v, %v", servers, err)
	}
}

// Symlinks inside the tree are not followed, to a config or to a directory.
func TestFindSkipsSymlinkedConfigs(t *testing.T) {
	outside := t.TempDir()
	cfg := []byte(`{"mcpServers": {"a": {"command": "npx"}}}`)
	if err := os.WriteFile(filepath.Join(outside, ".mcp.json"), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, ".mcp.json"), filepath.Join(root, ".mcp.json")); err != nil {
		t.Skipf("cannot create symlinks: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	servers, err := Find(root)
	if err != nil || len(servers) != 0 {
		t.Fatalf("servers = %+v, %v", servers, err)
	}
}
