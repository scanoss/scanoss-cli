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
	"regexp"
	"strings"
)

// Fields of the ai block of a rule that reports an MCP server in code. A rule fills them from
// the call, whatever its framework names them: name, command, args (a list), full_command (a
// whole command line), package (what the rule's own command runs), script (a server's source
// file, run by its language's interpreter), url, transport and role.
const (
	fieldName        = "name"
	fieldCommand     = "command"
	fieldArgs        = "args"
	fieldFullCommand = "full_command"
	fieldConfigFile  = "config_file"
	fieldPackage     = "package"
	fieldScript      = "script"
	fieldURL         = "url"
	fieldTransport   = "transport"
	fieldAPI         = "api"
	// fieldInferTransport is "url" on a rule whose client picks SSE for a URL that ends in /sse.
	fieldInferTransport = "infer_transport"
)

// privateFields are never reported: launch arguments and command lines are where code keeps
// credentials.
var privateFields = []string{fieldArgs, fieldFullCommand, fieldFullCommand + "_expr", fieldInferTransport}

// FromFields returns the server a card finding at file:line describes with its filled ai block.
// Its name is the one the code gives it, empty when it gives none.
func FromFields(file string, line int, f map[string]any) Server {
	s := Server{File: file, Line: line, Name: text(f, fieldName)}
	command, args := text(f, fieldCommand), stringsOf(f[fieldArgs])
	if full := strings.Fields(text(f, fieldFullCommand)); command == "" && len(full) > 0 {
		command, args = full[0], full[1:]
	}
	command, args = withoutEnv(command, args)
	if parts := strings.Fields(command); len(args) == 0 && len(parts) > 1 {
		command, args = parts[0], parts[1:]
	}
	if pkg := text(f, fieldPackage); pkg != "" && len(args) == 0 {
		args = []string{pkg}
	}
	if script := text(f, fieldScript); command == "" && script != "" {
		command, args = scriptRunner(script), []string{script}
	}
	declared := transportOf(text(f, fieldTransport))
	switch endpoint := safeURL(text(f, fieldURL)); {
	case command != "":
		s.Transport = TransportStdio
		s.Launcher = launcherName(command)
		if l, ok := launchedPackage(s.Launcher, args); ok {
			s.pkg, s.Package, s.Pinned = l, l.purl(), l.version != ""
		}
	case endpoint != "":
		s.URL, s.Transport, s.Placeholder = endpoint, declared, placeholderHost(endpoint)
		if s.Transport == "" || s.Transport == TransportStdio {
			s.Transport = TransportHTTP
			if text(f, fieldInferTransport) == fieldURL && ssePath(text(f, fieldURL)) {
				s.Transport = TransportSSE
			}
		}
	default:
		s.Transport = declared
	}
	return s
}

// Described reports whether the finding's fields said what the server runs or where it is.
func (s Server) Described() bool {
	return s.Launcher != "" || s.URL != ""
}

// Public returns the ai fields of a finding that are reported: without launch arguments, and
// with the URL and the transport as the server reports them.
func Public(f map[string]any, s Server) map[string]any {
	args := stringsOf(f[fieldArgs])
	for _, k := range privateFields {
		delete(f, k)
	}
	// Code may write a credential into any value: an expression is reported only when its literals
	// name a variable or a key, and an argument list with any string literal is not reported.
	for k, v := range f {
		if !strings.HasSuffix(k, "_expr") {
			continue
		}
		if expr, ok := v.(string); !ok || !safeExpr(expr) {
			delete(f, k)
		}
	}
	if strings.ContainsAny(text(f, fieldArgs+"_expr"), "\"'`") {
		delete(f, fieldArgs+"_expr")
	}
	// A command may be a whole command line: only the program it runs is reported.
	if _, ok := f[fieldCommand]; ok {
		program, _ := withoutEnv(text(f, fieldCommand), args)
		delete(f, fieldCommand)
		if words := strings.Fields(program); len(words) > 0 {
			f[fieldCommand] = words[0]
		}
	}
	// A config_file value that is not a path is the config itself, with whatever it holds.
	if v, ok := f[fieldConfigFile]; ok {
		if p, isText := v.(string); !isText || !configPath(p) {
			delete(f, fieldConfigFile)
		}
	}
	// One spelling per transport, the one a config's server has, also when the transport is inferred.
	if s.Transport != "" {
		f[fieldTransport] = s.Transport
	} else if declared := transportOf(text(f, fieldTransport)); declared != "" {
		f[fieldTransport] = declared
	} else {
		delete(f, fieldTransport)
	}
	// A script given as a URL keeps only what a server URL keeps.
	if v, ok := f[fieldScript].(string); ok && strings.Contains(v, "://") {
		if u := safeURL(v); u != "" {
			f[fieldScript] = u
		} else {
			delete(f, fieldScript)
		}
	}
	if _, ok := f[fieldURL]; ok {
		delete(f, fieldURL)
		if s.URL != "" {
			f[fieldURL] = s.URL
		}
	}
	return f
}

// plainTransport is a transport named by one short word; anything else is not reported.
var plainTransport = regexp.MustCompile(`^[a-z]{1,20}$`)

// transportOf reads a declared transport: stdio, sse, websocket, hosted, or http for
// streamable HTTP however it is written.
func transportOf(declared string) string {
	t := strings.ToLower(strings.NewReplacer("-", "", "_", "", " ", "").Replace(declared))
	switch {
	case t == "":
		return ""
	case strings.Contains(t, "sse"):
		return TransportSSE
	case strings.Contains(t, "http"):
		return TransportHTTP
	case t == "ws" || strings.Contains(t, "websocket"):
		return TransportWebSocket
	case plainTransport.MatchString(t):
		return t // stdio, hosted, or a framework's own name such as custom
	}
	return ""
}

// scriptRunner is the interpreter a client starts a server's source file with.
func scriptRunner(script string) string {
	if strings.HasSuffix(script, ".py") {
		return "python"
	}
	return "node"
}

func ssePath(endpoint string) bool {
	u, err := url.Parse(endpoint)
	return err == nil && strings.HasSuffix(strings.TrimSuffix(u.Path, "/"), "/sse")
}

// Reserved names never resolve (RFC 2606, RFC 6761): an endpoint there is a placeholder.
var (
	reservedTLDs    = []string{".invalid", ".example", ".test", ".localhost"}
	reservedDomains = []string{"example.com", "example.org", "example.net"}
)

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
	for _, d := range reservedDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func text(f map[string]any, k string) string {
	s, _ := f[k].(string)
	return strings.TrimSpace(s)
}

// stringsOf are the leading strings of a list: it stops at the first element that is not one
// (an expression), since what follows it can no longer be placed.
func stringsOf(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, e := range list {
		s, ok := e.(string)
		if !ok {
			break
		}
		out = append(out, s)
	}
	return out
}
