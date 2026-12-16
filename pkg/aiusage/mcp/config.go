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

// Package mcp finds the MCP servers that MCP client configs in a source tree launch or connect
// to, and judges each launched package with the SCANOSS vulnerabilities API.
package mcp

import (
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Transports of an MCP server.
const (
	TransportStdio = "stdio"
	TransportSSE   = "sse"
	TransportHTTP  = "http"
	// TransportWebSocket is declared in code only.
	TransportWebSocket = "websocket"
)

// Server is one server entry of an MCP client config.
type Server struct {
	// Name is the server's key in the config.
	Name string
	// File is the config's path relative to the scanned root, with forward slashes.
	File string
	// Line is the line of the server's key.
	Line      int
	Transport string
	// Launcher is the program a stdio server runs (npx, uvx, docker, node); empty for a remote one.
	Launcher string
	// Package is the purl of the package the launcher runs; empty when it names none.
	Package string
	// Pinned is true when the launch names one exact version.
	Pinned bool
	// URL is a remote server's endpoint, without credentials or query.
	URL string
	// Placeholder marks an endpoint on a reserved domain (.invalid, example.com, ...).
	Placeholder bool

	pkg launch
}

// configNames are the MCP client config files, by base name: Claude Desktop, Claude Code
// (.mcp.json), VS Code and Cursor (mcp.json), Cline and Windsurf.
var configNames = map[string]bool{
	"claude_desktop_config.json": true,
	".mcp.json":                  true,
	"mcp.json":                   true,
	"cline_mcp_settings.json":    true,
	"mcp_config.json":            true,
}

// settingsDirs hold a settings.json that may list MCP servers: VS Code (mcp.servers) and Zed
// (context_servers).
var settingsDirs = map[string]bool{".vscode": true, ".zed": true}

// skipDirs hold installed or generated code, never a project's own config.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, ".tox": true, "site-packages": true, "bower_components": true,
}

// maxConfigSize bounds what is read as a config; a larger JSON file is not a client config.
const maxConfigSize = 4 << 20

// IsConfig reports whether rel, a slash-separated path, names an MCP client config.
func IsConfig(rel string) bool {
	base := filepath.Base(rel)
	if configNames[base] {
		return true
	}
	return base == "settings.json" && settingsDirs[filepath.Base(filepath.Dir(rel))]
}

// Find returns the servers of every MCP client config under root, ordered by file and line.
// A config that does not parse is skipped with a warning.
func Find(root string) ([]Server, error) {
	var out []Server
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == root {
				return err
			}
			return nil
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || !d.Type().IsRegular() || !IsConfig(rel) {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > maxConfigSize {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			slog.Warn("mcp: cannot read config", "file", rel, "err", err)
			return nil
		}
		servers, err := Parse(filepath.ToSlash(rel), data)
		if err != nil {
			slog.Warn("mcp: config skipped", "file", rel, "err", err)
			return nil
		}
		out = append(out, servers...)
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out, err
}

// Parse returns the servers one MCP client config declares. Environment variables, headers and
// launch arguments are never copied: that is where configs keep credentials.
func Parse(file string, data []byte) ([]Server, error) {
	root, err := parseJSONC(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	var entries []member
	for _, key := range []string{"mcpServers", "servers", "context_servers"} {
		if m := root.get(key); m != nil && m.val.isObj {
			entries = append(entries, m.val.members...)
		}
	}
	// VS Code user and workspace settings nest the list under "mcp".
	if m := root.get("mcp"); m != nil {
		if s := m.val.get("servers"); s != nil && s.val.isObj {
			entries = append(entries, s.val.members...)
		}
	}
	var out []Server
	for _, e := range entries {
		if s, ok := parseServer(file, e); ok {
			out = append(out, s)
		}
	}
	return out, nil
}

func parseServer(file string, e member) (Server, bool) {
	spec := e.val
	if !spec.isObj {
		return Server{}, false
	}
	s := Server{Name: e.key, File: file, Line: e.line}
	command, args := commandOf(spec)
	if command != "" {
		s.Transport = TransportStdio
		s.Launcher = launcherName(command)
		if l, ok := launchedPackage(s.Launcher, args); ok {
			s.pkg = l
			s.Package = l.purl()
			s.Pinned = l.version != ""
		}
		return s, true
	}
	for _, key := range []string{"url", "serverUrl", "httpUrl"} {
		if raw := spec.stringOf(key); raw != "" {
			s.Transport = TransportHTTP
			declared := strings.ToLower(spec.stringOf("type") + spec.stringOf("transport"))
			if strings.Contains(declared, "sse") {
				s.Transport = TransportSSE
			}
			s.URL = safeURL(raw)
			return s, true
		}
	}
	return Server{}, false
}

// commandOf returns a stdio server's program and arguments: "command" with "args", Zed's
// {"command": {"path", "args"}}, or a whole command line in "command".
func commandOf(spec *node) (string, []string) {
	cmd := spec
	if m := spec.get("command"); m != nil && m.val.isObj {
		cmd = m.val
	}
	command := cmd.stringOf("command")
	if command == "" {
		command = cmd.stringOf("path")
	}
	var args []string
	if m := cmd.get("args"); m != nil {
		for _, item := range m.val.items {
			if item.isStr {
				args = append(args, item.str)
			}
		}
	}
	command, args = withoutEnv(command, args)
	if fields := strings.Fields(command); len(args) == 0 && len(fields) > 1 {
		return fields[0], fields[1:]
	}
	return strings.TrimSpace(command), args
}

// safeURL keeps the scheme, host and the path words of a URL: userinfo, query and any other path
// segment may carry a key.
func safeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + redactPath(u.EscapedPath())
}
