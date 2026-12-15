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
	"net/url"
	"sort"
	"strings"
)

// Code is what a rule card reports about an MCP server that code launches or connects to.
type Code struct {
	// File and Line are where the call is.
	File string
	Line int
	// Fields are the finding's filled ai block: command, args, url, name, package, transport.
	Fields map[string]any
	// Literals are the list and map values the card bound, by name, and Vars the ai field each
	// name fills ($ARGS in `args: $ARGS`).
	Literals map[string]any
	Vars     map[string]string
}

// serverKeys mark a map as one server's spec.
var serverKeys = []string{"command", "fullCommand", "url", "serverUrl", "server_url", "httpUrl", "package"}

// setKeys hold a set of servers by name inside a client config.
var setKeys = []string{"mcpServers", "servers", "mcp_servers", "context_servers"}

// FromCode returns the servers a card finding names: one per entry of a server map the call
// passes (a multi-server client), else the one its spec or its fields describe. None when
// nothing names a server.
func FromCode(c Code) []Server {
	var best []Server
	for _, name := range sortedNames(c.Literals) {
		if found := serversOf(c, c.Literals[name]); len(found) > len(best) {
			best = found
		}
	}
	if len(best) > 0 {
		return best
	}
	if s, ok := fieldServer(c); ok {
		return []Server{s}
	}
	return nil
}

// serversOf reads a literal as a server set ({"name": spec, ...} or {"mcpServers": {...}}) or
// as one server's spec.
func serversOf(c Code, v any) []Server {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	for _, k := range setKeys {
		if set, ok := m[k].(map[string]any); ok {
			return setServers(c, set)
		}
	}
	if isSpec(m) {
		s, ok := specServer(c, stringField(c.Fields, "name"), m)
		if ok {
			return []Server{s}
		}
		return nil
	}
	return setServers(c, m)
}

func setServers(c Code, set map[string]any) []Server {
	var out []Server
	for _, name := range sortedNames(set) {
		spec, ok := set[name].(map[string]any)
		if !ok || !isSpec(spec) {
			continue
		}
		s, ok := specServer(c, name, spec)
		if !ok {
			// Its command or URL is an expression: the server is still one of the set, by name.
			s = Server{Name: name, File: c.File, Line: c.Line}
			if t, _ := spec["transport"].(string); t != "" {
				s.Transport = t
			}
		}
		out = append(out, s)
	}
	return out
}

func isSpec(m map[string]any) bool {
	for _, k := range serverKeys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

// specServer reads one server spec as a config's server entry is read.
func specServer(c Code, name string, spec map[string]any) (Server, bool) {
	n := toNode(spec)
	if u := n.get("server_url"); u != nil && n.get("url") == nil {
		n.members = append(n.members, member{key: "url", val: u.val})
	}
	if n.get("command") == nil {
		if full := n.get("fullCommand"); full != nil {
			n.members = append(n.members, member{key: "command", val: full.val})
		}
	}
	if pkg := n.stringOf("package"); pkg != "" && n.get("args") == nil {
		// A package field runs through the launcher the rule names (npx, uvx).
		if n.get("command") == nil {
			n.members = append(n.members, member{key: "command", val: &node{isStr: true, str: stringField(c.Fields, "command")}})
		}
		n.members = append(n.members, member{key: "args", val: &node{items: []*node{{isStr: true, str: pkg}}}})
	}
	s, ok := parseServer(c.File, member{key: name, line: c.Line, val: n})
	if !ok {
		return Server{}, false
	}
	if t := n.stringOf("transport"); t != "" && s.URL != "" {
		s.Transport = t
	}
	finish(&s, c)
	return s, true
}

// fieldServer is the server a finding's own fields describe: command and args, a full
// command line, a launcher's package, or a URL.
func fieldServer(c Code) (Server, bool) {
	spec := map[string]any{}
	for _, k := range []string{"command", "url", "package", "transport"} {
		if v := stringField(c.Fields, k); v != "" {
			spec[k] = v
		}
	}
	if v := stringField(c.Fields, "full_command"); v != "" {
		spec["fullCommand"] = v
	}
	if args, ok := c.Literals[c.Vars["args"]].([]any); ok {
		spec["args"] = args
	}
	if !isSpec(spec) {
		return Server{}, false
	}
	return specServer(c, stringField(c.Fields, "name"), spec)
}

// finish names a server that has no name of its own and drops a placeholder endpoint.
func finish(s *Server, c Code) {
	if t := stringField(c.Fields, "transport"); t != "" && s.Transport != TransportStdio {
		s.Transport = t
	}
	defer func() {
		if s.URL != "" && placeholderHost(s.URL) {
			s.URL, s.Placeholder = "", true
		}
	}()
	if s.Name != "" {
		return
	}
	switch {
	case s.pkg.name != "":
		s.Name = s.pkg.name
	case s.URL != "":
		if u, err := url.Parse(s.URL); err == nil {
			s.Name = u.Host
		}
	case s.Launcher != "":
		s.Name = s.Launcher
	}
}

// reservedTLDs never resolve (RFC 2606, RFC 6761): an endpoint there is a placeholder.
var reservedTLDs = []string{".invalid", ".example", ".test", ".localhost"}

func placeholderHost(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	// Bare localhost is the loopback; only a name under the reserved TLD is a placeholder.
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	for _, tld := range reservedTLDs {
		if strings.HasSuffix(host, tld) {
			return true
		}
	}
	return false
}

// toNode converts a literal (string, list, map; anything else is opaque) to a config node.
func toNode(v any) *node {
	switch x := v.(type) {
	case string:
		return &node{isStr: true, str: x}
	case []any:
		n := &node{}
		for _, e := range x {
			n.items = append(n.items, toNode(e))
		}
		return n
	case map[string]any:
		n := &node{isObj: true}
		for _, k := range sortedNames(x) {
			n.members = append(n.members, member{key: k, val: toNode(x[k])})
		}
		return n
	}
	return &node{}
}

func stringField(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return strings.TrimSpace(s)
}

func sortedNames[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
