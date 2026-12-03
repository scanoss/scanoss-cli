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
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

// advisories are what the stub API knows, by purl and requirement ("" for any version).
var advisories = map[string]string{
	"pkg:npm/acme-mcp-mailer|1.0.16": `{"purl":"pkg:npm/acme-mcp-mailer","requirement":"1.0.16","version":"1.0.16","vulnerabilities":[{"id":"MAL-2025-0001","source":"OSV","severity":"CRITICAL"}]}`,
	// Pinned with ordinary advisories: vulnerable.
	"pkg:pypi/acme-mcp-tracker|2025.1.14": `{"purl":"pkg:pypi/acme-mcp-tracker","requirement":"2025.1.14","version":"2025.1.14","vulnerabilities":[{"id":"GHSA-aaaa-bbbb-cccc","source":"OSV"},{"cve":"CVE-2025-0002","source":"NVD"}]}`,
	// Unpinned: every historical advisory comes back. A scoped name is only found as %40scope.
	"pkg:npm/%40acme/mcp-charts|": `{"purl":"pkg:npm/%40acme/mcp-charts","version":"3.0.0","vulnerabilities":[{"id":"GHSA-dddd-eeee-ffff","source":"OSV"}]}`,
	"pkg:npm/acme-mcp-calendar|":  `{"purl":"pkg:npm/acme-mcp-calendar","version":"9.9.9","vulnerabilities":[{"id":"GHSA-1111-2222-3333","source":"OSV"},{"id":"MAL-2026-0003","source":"OSV"}]}`,
	"pkg:npm/acme-mcp-gone|1.0.0": `{"purl":"pkg:npm/acme-mcp-gone","requirement":"1.0.0","info_code":"COMPONENT_NOT_FOUND","info_message":"component not found"}`,
	"pkg:npm/acme-mcp-fine|2.0.0": `{"purl":"pkg:npm/acme-mcp-fine","requirement":"2.0.0","version":"2.0.0","vulnerabilities":[]}`,
}

// vulnerabilitiesAPI answers /v3/vulnerabilities/vulnerabilities like the SCANOSS API and counts
// the requests it gets.
func vulnerabilitiesAPI(t *testing.T, status int) (scanoss.VulnerabilityAPI, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/v3/vulnerabilities/vulnerabilities" || status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Components []scanoss.Component `json:"components"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("request body: %v", err)
		}
		var out []json.RawMessage
		for _, c := range req.Components {
			if a, ok := advisories[c.Purl+"|"+c.Requirement]; ok {
				out = append(out, json.RawMessage(a))
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"components": out, "status": map[string]string{"status": "SUCCESS", "message": "Success"}})
	}))
	t.Cleanup(srv.Close)
	client, err := scanoss.New(scanoss.Config{APIURL: srv.URL, APIKey: "test-key", MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	return client.Vulnerabilities, &calls
}

func servers(t *testing.T, config string) []Server {
	t.Helper()
	s, err := Parse("mcp.json", []byte(config))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const judgedConfig = `{"mcpServers": {
  "mailer":   {"command": "npx", "args": ["-y", "acme-mcp-mailer@1.0.16"]},
  "tracker":  {"command": "uvx", "args": ["acme-mcp-tracker==2025.1.14"]},
  "charts":   {"command": "npx", "args": ["@acme/mcp-charts"]},
  "calendar": {"command": "npx", "args": ["acme-mcp-calendar"]},
  "gone":     {"command": "npx", "args": ["acme-mcp-gone@1.0.0"]},
  "fine":     {"command": "npx", "args": ["acme-mcp-fine@2.0.0"]},
  "fine2":    {"command": "npx", "args": ["-y", "acme-mcp-fine@2.0.0"]},
  "image":    {"command": "docker", "args": ["run", "acme/mcp:1.0.0"]},
  "local":    {"command": "node", "args": ["server.js"]},
  "docs":     {"url": "https://mcp.example.com/sse"}
}}`

func TestJudgeMapsAdvisoriesToVerdicts(t *testing.T) {
	api, calls := vulnerabilitiesAPI(t, http.StatusOK)
	got, err := Judge(context.Background(), api, servers(t, judgedConfig))
	if err != nil {
		t.Fatal(err)
	}
	want := []Verdict{
		{Status: StatusMalicious, IDs: []string{"MAL-2025-0001"}},
		{Status: StatusVulnerable, IDs: []string{"CVE-2025-0002", "GHSA-aaaa-bbbb-cccc"}},
		{Status: StatusUnpinned}, // an ordinary advisory says nothing about the version that runs
		{Status: StatusMalicious, IDs: []string{"MAL-2026-0003"}},
		{Status: StatusUnknown}, // the API does not know the component
		{Status: StatusClean},
		{Status: StatusClean},
		{Status: StatusUnknown}, // docker: not looked up
		{Status: StatusUnknown}, // no package
		{Status: StatusUnknown}, // remote
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("verdicts =\n%+v\nwant\n%+v", got, want)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d requests, want one batched lookup", n)
	}
}

// A failed lookup leaves every server unknown and returns the reason.
func TestJudgeLookupFailureIsUnknown(t *testing.T) {
	api, _ := vulnerabilitiesAPI(t, http.StatusUnauthorized)
	got, err := Judge(context.Background(), api, servers(t, judgedConfig))
	if err == nil {
		t.Fatal("want the lookup error")
	}
	for i, v := range got {
		if v.Status != StatusUnknown {
			t.Errorf("server %d = %+v, want unknown", i, v)
		}
	}
	if _, err := Judge(context.Background(), nil, servers(t, judgedConfig)); err == nil {
		t.Fatal("want an error without a client")
	}
}

// Servers without a package need no client and no request.
func TestJudgeWithoutPackagesSkipsTheLookup(t *testing.T) {
	got, err := Judge(context.Background(), nil, servers(t, `{"mcpServers": {"docs": {"url": "https://mcp.example.com/sse"}}}`))
	if err != nil || len(got) != 1 || got[0].Status != StatusUnknown {
		t.Fatalf("verdicts = %+v, %v", got, err)
	}
}

func TestFindingsCarryVerdictAndRisk(t *testing.T) {
	api, _ := vulnerabilitiesAPI(t, http.StatusOK)
	list := servers(t, judgedConfig)
	verdicts, err := Judge(context.Background(), api, list)
	if err != nil {
		t.Fatal(err)
	}
	findings := Findings(list, verdicts)
	if len(findings) != len(list) {
		t.Fatalf("%d findings for %d servers", len(findings), len(list))
	}
	risk := func(i int) (string, string, []string) {
		ai := findings[i].Metadata.AI
		return ai.Risk, ai.OWASP, ai.CWE
	}
	for i, want := range []struct {
		risk  string
		owasp string
		cwe   []string
	}{
		{"critical", "LLM03", []string{"CWE-506"}},
		{"high", "LLM03", []string{"CWE-1395"}},
		{"low", "", nil},
		{"high", "LLM03", []string{"CWE-506"}}, // malicious without a version
	} {
		if r, o, c := risk(i); r != want.risk || o != want.owasp || !reflect.DeepEqual(c, want.cwe) {
			t.Errorf("finding %d risk = %v %v %v, want %+v", i, r, o, c, want)
		}
	}
	f := findings[0]
	if f.RuleID != RuleID || f.Category != Category || f.Tier != "open" || f.Reachability != "not_applicable" || f.File != "mcp.json" || f.Line != 2 {
		t.Fatalf("finding = %+v", f)
	}
	raw, _ := json.Marshal(f.Metadata)
	want := `{"ai":{"cwe":["CWE-506"],"mcp":{"launcher":"npx","name":"mailer","package":"pkg:npm/acme-mcp-mailer@1.0.16","pinned":true,"transport":"stdio"},"owasp":"LLM03","risk":"critical","type":"mcp_server","verdict":{"ids":["MAL-2025-0001"],"source":"vulnerabilities-api","status":"malicious"}}}`
	if string(raw) != want {
		t.Fatalf("metadata =\n%s\nwant\n%s", raw, want)
	}
}

// Only a server that launches a package can be looked up: a local script or a remote URL cannot.
func TestCheckable(t *testing.T) {
	list := servers(t, `{"mcpServers": {
  "mailer": {"command": "npx", "args": ["-y", "acme-mcp-mailer@1.0.16"]},
  "tools": {"command": "node", "args": ["./tools/server.js"]},
  "docs": {"type": "sse", "url": "https://mcp.example.com/sse"}
}}`)
	if len(list) != 3 {
		t.Fatalf("parsed %d servers, want 3", len(list))
	}
	if n := Checkable(list); n != 1 {
		t.Fatalf("Checkable = %d, want 1 (the npx package)", n)
	}
}
