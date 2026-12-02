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

package aiusage

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/scanoss/scanoss.go/pkg/sbom"
	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

// A rule reports the call it matches, with its typed metadata, and not the call its card excludes.
func TestScanReportsTypedFindings(t *testing.T) {
	report, err := Scan(context.Background(), "testdata/project", Options{RulesDir: "testdata/rules"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Format != sbom.AIUsageFormat || report.Reachability != "disabled" {
		t.Fatalf("report header = %q, %q", report.Format, report.Reachability)
	}
	if len(report.Findings) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(report.Findings), report.Findings)
	}
	f := report.Findings[0]
	if f.RuleID != "ai.test.acme-load-unsafe" || f.File != "app.py" || f.Line != 5 || f.Category != "model_load" || f.Tier != "open" {
		t.Fatalf("finding = %+v", f)
	}
	meta, _ := f.Metadata[MetadataKey].(map[string]any)
	if !reflect.DeepEqual(meta["cwe"], []any{"CWE-502"}) || meta["pinned"] != false || meta["risk"] != "high" {
		t.Fatalf("metadata = %#v, want typed cwe list and boolean", meta)
	}
	if _, repeated := meta["tier"]; repeated {
		t.Fatalf("metadata repeats the tier: %#v", meta)
	}
	want := sbom.AIUsageSummary{Findings: 1, ByCategory: map[string]int{"model_load": 1}, ByRisk: map[string]int{"high": 1}}
	if !reflect.DeepEqual(report.Summary, want) {
		t.Fatalf("summary = %+v, want %+v", report.Summary, want)
	}
}

func TestScanRejectsUnknownLanguage(t *testing.T) {
	if _, err := Scan(context.Background(), "testdata/project", Options{RulesDir: "testdata/rules", Languages: []string{"cobol"}}); err == nil {
		t.Fatal("want an error for an unsupported language")
	}
}

// A language without cards scans nothing rather than failing.
func TestScanSkipsLanguagesWithoutCards(t *testing.T) {
	report, err := Scan(context.Background(), "testdata/project", Options{RulesDir: "testdata/rules", Languages: []string{"typescript"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("got %d findings, want none", len(report.Findings))
	}
}

// vulnerabilitiesAPI answers every lookup with one malicious advisory for acme-mcp-mailer@1.0.16
// and an ordinary one for the unpinned @acme/mcp-charts.
func vulnerabilitiesAPI(t *testing.T) scanoss.VulnerabilityAPI {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"components":[
			{"purl":"pkg:npm/acme-mcp-mailer","requirement":"1.0.16","vulnerabilities":[{"id":"MAL-2025-0001","source":"OSV"}]},
			{"purl":"pkg:npm/%40acme/mcp-charts","vulnerabilities":[{"id":"GHSA-dddd-eeee-ffff","source":"OSV"}]}
		],"status":{"status":"SUCCESS","message":"Success"}}`))
	}))
	t.Cleanup(srv.Close)
	client, err := scanoss.New(scanoss.Config{APIURL: srv.URL, APIKey: "test-key", MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	return client.Vulnerabilities
}

// MCP servers share the findings list and the summary with card findings.
func TestScanReportsMCPServers(t *testing.T) {
	report, err := Scan(context.Background(), "testdata/agent", Options{RulesDir: "testdata/rules", Vulnerabilities: vulnerabilitiesAPI(t)})
	if err != nil {
		t.Fatal(err)
	}
	want := sbom.AIUsageSummary{
		Findings:   4,
		ByCategory: map[string]int{"model_load": 1, "mcp_server": 3},
		ByRisk:     map[string]int{"high": 1, "critical": 1, "low": 1, "info": 1},
	}
	if !reflect.DeepEqual(report.Summary, want) {
		t.Fatalf("summary = %+v, want %+v", report.Summary, want)
	}
	var statuses []string
	for _, f := range report.Findings {
		if f.Category == "mcp_server" {
			ai := f.Metadata[MetadataKey].(map[string]any)
			statuses = append(statuses, ai["verdict"].(map[string]any)["status"].(string))
		}
	}
	if !reflect.DeepEqual(statuses, []string{"malicious", "unpinned", "unknown"}) {
		t.Fatalf("verdicts = %v", statuses)
	}
}

// --languages json reads only the MCP configs; a language list without json skips them.
func TestScanLanguagesSelectMCP(t *testing.T) {
	for langs, want := range map[string]map[string]int{
		"json":   {"mcp_server": 3},
		"python": {"model_load": 1},
	} {
		report, err := Scan(context.Background(), "testdata/agent", Options{RulesDir: "testdata/rules", Languages: []string{langs}})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(report.Summary.ByCategory, want) {
			t.Errorf("--languages %s: %v, want %v", langs, report.Summary.ByCategory, want)
		}
	}
}
