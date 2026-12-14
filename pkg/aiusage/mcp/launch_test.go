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
	"strings"
	"testing"
)

func TestLaunchedPackagePurls(t *testing.T) {
	tests := []struct {
		command string
		args    []string
		purl    string
		pinned  bool
	}{
		{"npx", []string{"-y", "acme-mcp@1.0.16"}, "pkg:npm/acme-mcp@1.0.16", true},
		{"npx", []string{"@acme/mcp-chart"}, "pkg:npm/%40acme/mcp-chart", false},
		{"npx", []string{"-y", "@acme/mcp-chart@2.0.0-beta.1"}, "pkg:npm/%40acme/mcp-chart@2.0.0-beta.1", true},
		{"npx", []string{"acme-mcp@^1.2"}, "pkg:npm/acme-mcp", false},
		{"npx", []string{"acme-mcp@latest"}, "pkg:npm/acme-mcp", false},
		{"npx", []string{"-p", "acme-mcp@1.0.0", "acme-bin"}, "pkg:npm/acme-mcp@1.0.0", true},
		{"npx", []string{"--package=@acme/mcp@1.0.0", "acme-bin"}, "pkg:npm/%40acme/mcp@1.0.0", true},
		{`C:\Program Files\nodejs\npx.cmd`, []string{"-y", "acme-mcp"}, "pkg:npm/acme-mcp", false},
		{"bunx", []string{"acme-mcp@3.1.4"}, "pkg:npm/acme-mcp@3.1.4", true},
		{"pnpx", []string{"acme-mcp"}, "pkg:npm/acme-mcp", false},
		{"pnpm", []string{"dlx", "acme-mcp@1.0.0"}, "pkg:npm/acme-mcp@1.0.0", true},
		{"yarn", []string{"dlx", "acme-mcp"}, "pkg:npm/acme-mcp", false},
		{"npm", []string{"exec", "--yes", "acme-mcp@1.0.0"}, "pkg:npm/acme-mcp@1.0.0", true},
		{"uvx", []string{"acme-mcp-git==2025.1.14"}, "pkg:pypi/acme-mcp-git@2025.1.14", true},
		{"uvx", []string{"acme-mcp-git@0.6.2"}, "pkg:pypi/acme-mcp-git@0.6.2", true},
		{"uvx", []string{"Acme_MCP.Git>=1.0"}, "pkg:pypi/acme-mcp-git", false},
		{"uvx", []string{"--python", "3.12", "acme-mcp"}, "pkg:pypi/acme-mcp", false},
		{"uvx", []string{"-p", "3.12", "acme-mcp"}, "pkg:pypi/acme-mcp", false},
		{"uvx", []string{"--from", "acme-mcp[cli]==1.2.0", "acme-bin"}, "pkg:pypi/acme-mcp@1.2.0", true},
		{"pipx", []string{"run", "acme-mcp"}, "pkg:pypi/acme-mcp", false},
		{"pipx", []string{"run", "--spec", "acme-mcp==0.9.1", "acme-bin"}, "pkg:pypi/acme-mcp@0.9.1", true},
		{"docker", []string{"run", "-i", "--rm", "-e", "TOKEN", "acme/mcp-github"}, "pkg:docker/acme/mcp-github", false},
		{"docker", []string{"run", "-i", "acme/mcp-github:latest"}, "pkg:docker/acme/mcp-github", false},
		{"docker", []string{"run", "-i", "acme/mcp-github:1.4.2"}, "pkg:docker/acme/mcp-github@1.4.2", true},
		{"docker", []string{"run", "ghcr.io/acme/mcp-browser:v2"}, "pkg:docker/acme/mcp-browser@v2?repository_url=ghcr.io", true},
		{"docker", []string{"run", "localhost:5000/mcp"}, "pkg:docker/mcp?repository_url=localhost:5000", false},
		{"podman", []string{"run", "--rm", "--", "acme/mcp"}, "pkg:docker/acme/mcp", false},
	}
	for _, tc := range tests {
		l, ok := launchedPackage(launcherName(tc.command), tc.args)
		if !ok {
			t.Errorf("%s %v: no package, want %s", tc.command, tc.args, tc.purl)
			continue
		}
		if got := l.purl(); got != tc.purl || (l.version != "") != tc.pinned {
			t.Errorf("%s %v = %s pinned=%v, want %s pinned=%v", tc.command, tc.args, got, l.version != "", tc.purl, tc.pinned)
		}
	}
}

// Anything that is not a registry package must not become a purl.
func TestLaunchedPackageRejectsNonPackages(t *testing.T) {
	tests := []struct {
		command string
		args    []string
	}{
		{"node", []string{"server.js"}},
		{"python", []string{"-m", "acme_mcp"}},
		{"npx", []string{"./local-server"}},
		{"npx", []string{"https://example.com/acme.tgz"}},
		{"npx", []string{"acme-mcp@github:acme/mcp"}},
		{"npx", []string{"--", "acme-mcp"}},
		{"npx", []string{"-y"}},
		{"uvx", []string{"git+https://example.com/acme/mcp"}},
		{"uvx", []string{"/opt/acme/dist/acme_mcp-1.0-py3-none-any.whl"}},
		{"pipx", []string{"install", "acme-mcp"}},
		{"docker", []string{"compose", "up"}},
		{"docker", []string{"run", "-e", "TOKEN"}},
		{"docker", []string{"run", "acme/mcp@sha256:short"}},
	}
	for _, tc := range tests {
		if l, ok := launchedPackage(launcherName(tc.command), tc.args); ok {
			t.Errorf("%s %v = %s, want no package", tc.command, tc.args, l.purl())
		}
	}
}

func TestLaunchedPackageDigestPins(t *testing.T) {
	ref := "acme/mcp@sha256:" + strings.Repeat("ab", 32)
	l, ok := launchedPackage("docker", []string{"run", ref})
	if !ok || l.purl() != "pkg:docker/acme/mcp@sha256:"+strings.Repeat("ab", 32) {
		t.Fatalf("digest launch = %+v, %v", l, ok)
	}
}
