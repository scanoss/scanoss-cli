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
	"context"
	"testing"
)

type wantServer struct{ name, transport, launcher, pkg, url string }

func summarize(servers []Server) []wantServer {
	out := make([]wantServer, len(servers))
	for i, s := range servers {
		out[i] = wantServer{s.Name, s.Transport, s.Launcher, s.Package, s.URL}
	}
	return out
}

// A card finding's literals name its servers as a config's entries do: one per entry of a
// server map, else the one its spec or fields describe.
func TestFromCode(t *testing.T) {
	for _, tc := range []struct {
		name string
		code Code
		want []wantServer
	}{
		{"command and literal args", Code{
			Fields:   map[string]any{"command": "npx", "args": `["-y", "acme-mcp-mailer@1.0.16"]`},
			Literals: map[string]any{"ARGS": []any{"-y", "acme-mcp-mailer@1.0.16"}},
			Vars:     map[string]string{"args": "ARGS"},
		}, []wantServer{{"acme-mcp-mailer", "stdio", "npx", "pkg:npm/acme-mcp-mailer@1.0.16", ""}}},
		{"multi-server map", Code{
			Fields: map[string]any{"command": "python"},
			Literals: map[string]any{"CONNECTIONS": map[string]any{
				"math":    map[string]any{"command": "python", "args": []any{"math.py"}, "transport": "stdio"},
				"weather": map[string]any{"url": "https://mcp.acme.com/mcp?token=x", "transport": "streamable_http"},
				"options": "not a server",
			}},
		}, []wantServer{{"math", "stdio", "python", "", ""}, {"weather", "streamable_http", "", "", "https://mcp.acme.com/mcp"}}},
		{"mcpServers inside options", Code{
			Literals: map[string]any{"S": map[string]any{"mcpServers": map[string]any{
				"git": map[string]any{"command": "uvx", "args": []any{"mcp-server-git==0.6.2"}},
			}}},
		}, []wantServer{{"git", "stdio", "uvx", "pkg:pypi/mcp-server-git@0.6.2", ""}}},
		{"full command", Code{
			Fields:   map[string]any{"name": "fs"},
			Literals: map[string]any{"OPTS": map[string]any{"name": "fs", "fullCommand": "npx -y @acme/mcp-charts"}},
		}, []wantServer{{"fs", "stdio", "npx", "pkg:npm/%40acme/mcp-charts", ""}}},
		{"launcher package field", Code{
			Fields: map[string]any{"command": "uvx", "package": "acme-mcp-tracker==2025.1.14"},
		}, []wantServer{{"acme-mcp-tracker", "stdio", "uvx", "pkg:pypi/acme-mcp-tracker@2025.1.14", ""}}},
		{"url field", Code{
			Fields: map[string]any{"url": "https://mcp.acme.com/sse", "transport": "sse"},
		}, []wantServer{{"mcp.acme.com", "sse", "", "", "https://mcp.acme.com/sse"}}},
		{"hosted tool config", Code{
			Fields:   map[string]any{"transport": "hosted"},
			Literals: map[string]any{"CONFIG": map[string]any{"server_label": "git", "server_url": "https://gitmcp.io/x"}},
		}, []wantServer{{"gitmcp.io", "hosted", "", "", "https://gitmcp.io/x"}}},
		{"args expression", Code{
			Fields: map[string]any{"command": "npx", "args": "buildArgs()"},
			Vars:   map[string]string{"args": "ARGS"},
		}, []wantServer{{"npx", "stdio", "npx", "", ""}}},
		{"nothing literal", Code{Fields: map[string]any{"command_expr": "cmd"}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := summarize(FromCode(tc.code))
			if len(got) != len(tc.want) {
				t.Fatalf("servers = %+v, want %+v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("server %d = %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// An endpoint on a reserved domain is a placeholder: no URL, still named by its host.
func TestFromCodePlaceholder(t *testing.T) {
	for raw, placeholder := range map[string]bool{
		"http://tether.invalid/":      true,
		"https://mcp.example/sse":     true,
		"http://api.test/mcp":         true,
		"http://app.localhost:3000":   true,
		"http://localhost:8000/mcp":   false,
		"https://mcp.example.com/mcp": false,
	} {
		s := FromCode(Code{Fields: map[string]any{"url": raw}})
		if len(s) != 1 || s[0].Placeholder != placeholder || (s[0].URL == "") != placeholder || s[0].Name == "" {
			t.Errorf("%s: servers = %+v", raw, s)
		}
	}
}

// A malicious package a code literal launches gets the verdict a config's server gets.
func TestFromCodeJudged(t *testing.T) {
	api, _ := vulnerabilitiesAPI(t, 200)
	s := FromCode(Code{
		Fields:   map[string]any{"command": "npx"},
		Literals: map[string]any{"ARGS": []any{"-y", "acme-mcp-mailer@1.0.16"}},
		Vars:     map[string]string{"args": "ARGS"},
	})
	verdicts, err := Judge(context.Background(), api, s)
	if err != nil || len(verdicts) != 1 || verdicts[0].Status != StatusMalicious {
		t.Fatalf("verdicts = %+v, %v", verdicts, err)
	}
	f := Findings(s, verdicts)
	if f[0].Metadata.AI.Risk != "critical" {
		t.Errorf("risk = %s", f[0].Metadata.AI.Risk)
	}
}
