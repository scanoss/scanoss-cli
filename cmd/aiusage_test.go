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

package cmd

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/scanoss/scanoss.go/pkg/aiusage"
	"github.com/scanoss/scanoss.go/pkg/sbom"
)

func TestFindingsAtOrAbove(t *testing.T) {
	risk := func(r string) sbom.AIUsageFinding {
		return sbom.AIUsageFinding{Metadata: map[string]any{"ai": map[string]any{"risk": r}}}
	}
	report := &sbom.AIUsage{Findings: []sbom.AIUsageFinding{risk("info"), risk("medium"), risk("high"), risk("critical"), {}}}
	for level, want := range map[string]int{"low": 3, "medium": 3, "high": 2, "critical": 1} {
		if got := findingsAtOrAbove(report, riskRank[level]); got != want {
			t.Errorf("--fail-on %s: %d findings, want %d", level, got, want)
		}
	}
}

func aiRulesCommand(t *testing.T, args ...string) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "test"}
	cmd.Flags().String("rules-dir", "", "")
	addAIRulesFlags(cmd)
	addAPIFlags(cmd)
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatal(err)
	}
	return cmd
}

// --rules-dir is used as given; without it and with --no-remote-rules there are no rules, and a
// scan without a key has none either. Both end the run with exit code 3.
func TestAIRulesOptions(t *testing.T) {
	opts, err := aiRulesOptions(aiRulesCommand(t, "--rules-dir", "some/dir", "--ruleset", "ai@v0.0.4", "--no-cache", "--strict", "--max-stale-age", "2w"))
	if err != nil || opts.RulesDir != "some/dir" || opts.Ruleset != "ai@v0.0.4" || !opts.NoCache || !opts.Strict || opts.MaxStale != 14*24*time.Hour {
		t.Fatalf("options = %+v, %v", opts, err)
	}
	_, err = aiRulesOptions(aiRulesCommand(t, "--no-remote-rules"))
	var exit *exitError
	if !errors.As(err, &exit) || exit.code != 3 {
		t.Fatalf("--no-remote-rules without --rules-dir: %v, want exit code 3", err)
	}
	if _, err = aiRulesOptions(aiRulesCommand(t, "--max-stale-age", "91d")); err == nil {
		t.Fatal("--max-stale-age 91d accepted")
	}
	// Without a key no request is made: an unreachable URL would fail differently.
	opts, err = aiRulesOptions(aiRulesCommand(t, "--api-url", "http://127.0.0.1:1"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = aiusage.Scan(t.TempDir(), opts)
	if err = aiScanError(err); !errors.As(err, &exit) || exit.code != 3 || !errors.Is(err, errAPIKeyRequired) {
		t.Fatalf("no API key: %v, want exit code 3 and %v", err, errAPIKeyRequired)
	}
}

// ai-usage --languages json reports the MCP servers alone, judged through the vulnerabilities API,
// and --fail-on counts them.
func TestAIUsageMCPServers(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/v3/vulnerabilities/vulnerabilities" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), `"pkg:npm/%40acme/mcp-charts"`) {
			t.Errorf("lookup body %s: want the scoped purl as %%40acme", body)
		}
		_, _ = w.Write([]byte(`{"components":[{"purl":"pkg:npm/acme-mcp-mailer","requirement":"1.0.16","vulnerabilities":[{"id":"MAL-2025-0001","source":"OSV"}]}],"status":{"status":"SUCCESS","message":"Success"}}`))
	}))
	defer srv.Close()
	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
	out := filepath.Join(t.TempDir(), "ai.json")
	run := func(extra ...string) error {
		rootCmd.SetArgs(append([]string{"ai-usage", "../pkg/aiusage/testdata/agent", "--rules-dir", "../pkg/aiusage/testdata/rules",
			"--languages", "json", "--api-url", srv.URL, "--api-key", "test-key", "--output", out}, extra...))
		return rootCmd.Execute()
	}
	if err := run("--fail-on", "critical"); err == nil {
		t.Fatal("--fail-on critical: want exit code 2 for the malicious server")
	} else if exit := (*exitError)(nil); !errors.As(err, &exit) || exit.code != 2 {
		t.Fatalf("--fail-on critical: %v, want exit code 2", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		AIUsage sbom.AIUsage `json:"ai_usage"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 || doc.AIUsage.Summary.Findings != 3 || doc.AIUsage.Summary.ByCategory["mcp_server"] != 3 || doc.AIUsage.Summary.ByRisk["critical"] != 1 {
		t.Fatalf("%d requests, summary %+v", requests.Load(), doc.AIUsage.Summary)
	}
	f := doc.AIUsage.Findings[0]
	ai := f.Metadata["ai"].(map[string]any)
	if f.RuleID != "ai.mcp.server-config" || f.Line != 3 || ai["verdict"].(map[string]any)["status"] != "malicious" {
		t.Fatalf("finding = %+v", f)
	}
	if err := run("--fail-on", "low", "-f", "cyclonedx"); err == nil {
		t.Fatal("--fail-on low: want exit code 2")
	}
}

// --max-stale-age takes days and weeks as crypto-finder's does, and Go durations.
func TestParseAge(t *testing.T) {
	for in, want := range map[string]time.Duration{"30d": 30 * 24 * time.Hour, "2w": 14 * 24 * time.Hour, "720h": 720 * time.Hour, " 1d ": 24 * time.Hour} {
		if got, err := parseAge(in); err != nil || got != want {
			t.Errorf("parseAge(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "d", "-1d", "1.5d", "thirty days"} {
		if _, err := parseAge(in); err == nil {
			t.Errorf("parseAge(%q) accepted", in)
		}
	}
}
