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
	"log/slog"
	"net/url"
	"path/filepath"
	"sort"
	"strings"

	"github.com/scanoss/reach/configfile"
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

// configGlobs are the MCP client configs: Claude Desktop, Claude Code (.mcp.json), VS Code and
// Cursor (mcp.json), Cline, Windsurf, and the VS Code and Zed settings that may list servers.
var configGlobs = []string{
	"**/claude_desktop_config.json",
	"**/.mcp.json",
	"**/mcp.json",
	"**/cline_mcp_settings.json",
	"**/mcp_config.json",
	"**/.vscode/settings.json",
	"**/.zed/settings.json",
}

// skipDirs hold installed or generated code, never a project's own config.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, ".tox": true, "site-packages": true, "bower_components": true,
}

// maxConfigSize bounds what is read as a config; a larger JSON file is not a client config.
const maxConfigSize = 4 << 20

// skipNames leaves out every directory named in skipDirs. reach's gitignore matcher is not
// used because it also skips hidden directories, where .vscode and .zed configs live.
type skipNames struct{}

func (skipNames) ShouldSkip(path string, isDir bool) bool {
	return isDir && skipDirs[filepath.Base(path)]
}

// configPatterns reads every MCP client config as JSON with comments and trailing commas.
func configPatterns() []configfile.Pattern {
	out := make([]configfile.Pattern, len(configGlobs))
	for i, g := range configGlobs {
		out[i] = configfile.Pattern{Glob: g, Format: configfile.FormatJSON}
	}
	return out
}

// IsConfig reports whether rel, a relative path, names an MCP client config.
func IsConfig(rel string) bool {
	rel = filepath.ToSlash(rel) // a Windows path matches as its slash form
	for _, g := range configGlobs {
		if configfile.MatchGlob(g, rel) {
			return true
		}
	}
	return false
}

// Find returns the servers of every MCP client config under root, ordered by file and line.
// A config that cannot be read or parsed, or is over maxConfigSize, is skipped with a warning.
func Find(root string) ([]Server, error) {
	opts := configfile.Options{Patterns: configPatterns(), Skip: skipNames{}, MaxBytes: maxConfigSize}
	entries, warnings, err := configfile.Scan(root, opts)
	if err != nil {
		return nil, err
	}
	for _, w := range warnings {
		// The walk also reports unreadable directories; only configs concern this scan.
		if IsConfig(w.File) {
			slog.Warn("mcp: config skipped", "file", w.File, "reason", w.Reason)
		}
	}
	var out []Server
	for len(entries) > 0 {
		n := 1
		for n < len(entries) && entries[n].File == entries[0].File {
			n++
		}
		out = append(out, serversOf(entries[0].File, treeOf(entries[:n]))...)
		entries = entries[n:]
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out, nil
}

// Parse returns the servers one MCP client config declares. Environment variables, headers and
// launch arguments are never copied: that is where configs keep credentials.
func Parse(file string, data []byte) ([]Server, error) {
	entries, err := configfile.Parse(configfile.FormatJSON, file, data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	return serversOf(file, treeOf(entries)), nil
}

func serversOf(file string, root *node) []Server {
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
	return out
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
