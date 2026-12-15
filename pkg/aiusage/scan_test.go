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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/fragbuild"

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
	meta := f.Metadata.AI
	if !reflect.DeepEqual(meta.CWE, []string{"CWE-502"}) || meta.Extra["pinned"] != false || meta.Risk != "high" {
		t.Fatalf("metadata = %#v, want typed cwe list and boolean", meta)
	}
	if _, repeated := meta.Extra["tier"]; repeated {
		t.Fatalf("metadata repeats the tier: %#v", meta)
	}
	want := sbom.AIUsageSummary{Findings: 1, ByCategory: map[string]int{"model_load": 1}, ByRisk: map[string]int{"high": 1}}
	if !reflect.DeepEqual(report.Summary, want) {
		t.Fatalf("summary = %+v, want %+v", report.Summary, want)
	}
}

// Files under test folders are skipped unless IncludeTests is set.
func TestScanSkipsTestFolders(t *testing.T) {
	src, err := os.ReadFile("testdata/project/app.py")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "tests"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "tests", "app.py"), src, 0o644); err != nil {
		t.Fatal(err)
	}
	rules, err := filepath.Abs("testdata/rules")
	if err != nil {
		t.Fatal(err)
	}
	for _, include := range []bool{false, true} {
		report, err := Scan(context.Background(), root, Options{RulesDir: rules, IncludeTests: include})
		if err != nil {
			t.Fatal(err)
		}
		if got, want := len(report.Findings), map[bool]int{false: 0, true: 1}[include]; got != want {
			t.Fatalf("IncludeTests=%v: got %d findings, want %d: %+v", include, got, want, report.Findings)
		}
	}
}

// Two calls of one rule on one line that report different models are two findings.
func TestScanKeepsNestedCallsOnOneLine(t *testing.T) {
	root := t.TempDir()
	rules := filepath.Join(root, "rules", "python", "acme")
	if err := os.MkdirAll(rules, 0o755); err != nil {
		t.Fatal(err)
	}
	card := `# Invented rule for tests: acme is not a real library.
format: scanoss-cards/3
rules:
  ai.test.acme-pick:
    severity: "INFO"
    message: "acme.pick selects a model"
    ai: {type: model_usage, provider: acme, api: acme.pick, model: $MODEL, risk: info, tier: open}
cards:
- rule: ai.test.acme-pick
  match:
    call: acme.pick
    args:
      "0": {bind: MODEL, string: true}
`
	if err := os.WriteFile(filepath.Join(rules, "rules.cards"), []byte(card), 0o644); err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(root, "project")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	src := "import acme\n\n\ndef f():\n    return acme.pick(\"outer\", acme.pick(\"inner\"))\n"
	if err := os.WriteFile(filepath.Join(project, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := Scan(context.Background(), project, Options{RulesDir: filepath.Join(root, "rules")})
	if err != nil {
		t.Fatal(err)
	}
	var models []string
	for _, f := range report.Findings {
		models = append(models, f.Metadata.AI.Model)
	}
	sort.Strings(models)
	if !reflect.DeepEqual(models, []string{"inner", "outer"}) {
		t.Fatalf("models = %v, want [inner outer]", models)
	}
}

// A card this version cannot read (an unknown key in a card, a call pattern or a flow card) is left out
// with a warning naming it; every other card of the ruleset, of the same file too, still reports.
func TestScanWarnsOnSkippedCards(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "rules")
	if err := os.CopyFS(rules, os.DirFS("testdata/rules")); err != nil {
		t.Fatal(err)
	}
	// Invented rules for tests: acme is not a real library.
	future := `format: scanoss-cards/3
rules:
  ai.test.acme-load:
    severity: "INFO"
    message: "acme.load loads a model"
    ai: {type: model_load, provider: acme, api: acme.load, risk: info, tier: open}
  ai.test.acme-future:
    severity: "INFO"
    message: "a card with a key this version does not know"
    ai: {type: model_load, provider: acme, api: acme.load, risk: high, tier: open}
cards:
- rule: ai.test.acme-load
  match: {call: acme.load}
- rule: ai.test.acme-future
  match: {call: acme.load}
  teleport: true
`
	flow := `format: scanoss-cards/4
rules:
  ai.test.acme-flow-future:
    severity: "INFO"
    message: "a flow card with a key this version does not know"
    ai: {type: prompt_flow, risk: critical, tier: open}
cards:
- rule: ai.test.acme-flow-future
  flow:
    from: {teleport: {output: text}}
    to: {call: [os.system]}
`
	pattern := `format: scanoss-cards/4
rules:
  ai.test.acme-pattern-future:
    severity: "INFO"
    message: "a pattern with a key this version does not know"
    ai: {type: model_load, provider: acme, api: acme.load, risk: high, tier: open}
cards:
- rule: ai.test.acme-pattern-future
  match: {call: acme.load, teleport: true}
`
	for name, text := range map[string]string{"future.cards": future, "flow.cards": flow, "pattern.cards": pattern} {
		if err := os.WriteFile(filepath.Join(rules, "python", "acme", name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	report, err := Scan(context.Background(), "testdata/project", Options{RulesDir: rules})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range report.Findings {
		got = append(got, fmt.Sprintf("%s:%d", f.RuleID, f.Line))
	}
	want := []string{"ai.test.acme-load:5", "ai.test.acme-load-unsafe:5", "ai.test.acme-load:9"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
	if n := report.Rules[0].SkippedCards; n != 3 {
		t.Errorf("skipped_cards = %d, want 3", n)
	}
	out := buf.String()
	for _, w := range []string{
		"rule=ai.test.acme-future file=python/acme/future.cards",
		"rule=ai.test.acme-flow-future file=python/acme/flow.cards",
		"rule=ai.test.acme-pattern-future file=python/acme/pattern.cards",
	} {
		if !strings.Contains(out, "level=WARN") || !strings.Contains(out, w) {
			t.Errorf("warnings = %q, want one for %s", out, w)
		}
	}
	if !strings.Contains(out, "teleport") {
		t.Errorf("warnings = %q, want the reason naming the unknown key", out)
	}
}

// writeTree writes files (path relative to root: text) under root.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, text := range files {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Invented rules for tests: acme is not a real library. The flow card takes its sources from the
// rules whose ai block reports text output.
var flowRules = map[string]string{
	"rules/python/acme/usage.cards": `format: scanoss-cards/3
rules:
  ai.test.acme-ask:
    severity: "INFO"
    message: "acme.ask returns text"
    ai: {type: model_usage, provider: acme, api: acme.ask, model: $MODEL, risk: info, tier: open, output: text}
cards:
- rule: ai.test.acme-ask
  match: {call: acme.ask, args: {model: {bind: MODEL, string: true}}}
`,
	"rules/python/acme/flow.cards": `format: scanoss-cards/4
rules:
  ai.test.acme-to-shell:
    severity: "INFO"
    message: "acme text reaches a shell"
    ai: {type: prompt_flow, risk: critical, owasp: LLM05, cwe: [CWE-78], tier: open}
cards:
- rule: ai.test.acme-to-shell
  flow:
    from: {rules: {output: text}}
    to: {call: [os.system]}
    mode: cross-file
`,
}

// A model's answer passes through three files to a shell.
var flowProject = map[string]string{
	"project/llm.py":   "import acme\n\n\ndef ask(q):\n    return acme.ask(q, model=\"m1\")\n",
	"project/tools.py": "import os\n\n\ndef shell(cmd):\n    os.system(cmd)\n",
	"project/app.py":   "from llm import ask\nfrom tools import shell\n\n\ndef main():\n    shell(ask(\"q\"))\n",
}

// A prompt_flow finding carries its flow rule's metadata, each step of the flow across the files
// with its function, and the source call's provider and model, with that call (source) and the sink.
func TestScanReportsCrossFileFlow(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, flowRules)
	writeTree(t, root, flowProject)
	report, err := Scan(context.Background(), filepath.Join(root, "project"), Options{RulesDir: filepath.Join(root, "rules"), Reachability: true})
	if err != nil {
		t.Fatal(err)
	}
	if n := report.Rules[0].SkippedCards; n != 0 {
		t.Errorf("skipped_cards = %d, want none", n)
	}
	var flows []sbom.AIUsageFinding
	for _, f := range report.Findings {
		if f.Category == CategoryPromptFlow {
			flows = append(flows, f)
		}
	}
	if len(flows) != 1 {
		t.Fatalf("got %d prompt_flow findings, want 1: %+v", len(flows), report.Findings)
	}
	f := flows[0]
	ai := f.Metadata.AI
	if f.RuleID != "ai.test.acme-to-shell" || f.File != "tools.py" || f.Line != 5 || ai.Risk != "critical" || ai.OWASP != "LLM05" {
		t.Errorf("finding = %s %s:%d %+v, want the flow rule's at the sink", f.RuleID, f.File, f.Line, ai)
	}
	if ai.Provider != "acme" || ai.Model != "m1" || ai.ModelResolution != ModelLiteral {
		t.Errorf("provider %q model %q (%s), want acme m1 (literal)", ai.Provider, ai.Model, ai.ModelResolution)
	}
	ends, _ := json.Marshal([]any{ai.Extra["source"], ai.Extra["sink"]})
	if want := `[{"api":"acme.ask","file":"llm.py","line":5,"rule":"ai.test.acme-ask"},{"api":"os.system","file":"tools.py","line":5}]`; string(ends) != want {
		t.Errorf("source and sink = %s, want %s", ends, want)
	}
	var steps []string
	for _, st := range f.Flow {
		steps = append(steps, fmt.Sprintf("%s %s:%d %s", st.Kind, st.File, st.Line, st.Function))
	}
	want := []string{"source llm.py:5 llm.ask", "return app.py:6 app.main", "call_arg app.py:6 app.main", "parameter tools.py:4 tools.shell", "sink tools.py:5 tools.shell"}
	if !reflect.DeepEqual(steps, want) {
		t.Errorf("steps = %q, want %q", steps, want)
	}
	if f.FlowTruncated || f.Reachability != sbom.AIReachable || f.EntryPoint == nil || f.EntryPoint.File != "app.py" {
		t.Errorf("truncated %v, reachability %q from %+v; want reachable from app.py", f.FlowTruncated, f.Reachability, f.EntryPoint)
	}
}

// A flow from a call pattern starts at the call itself: its source names no rule.
func TestScanFlowFromCallPatternHasNoSourceRule(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"rules/python/acme/flow.cards": `format: scanoss-cards/4
rules:
  ai.test.acme-to-shell:
    severity: "INFO"
    message: "acme text reaches a shell"
    ai: {type: prompt_flow, risk: critical, owasp: LLM05, cwe: [CWE-78], tier: open}
cards:
- rule: ai.test.acme-to-shell
  flow:
    from: {call: [acme.ask]}
    to: {call: [os.system]}
`,
		"project/app.py": "import os\nimport acme\n\n\ndef run():\n    os.system(acme.ask(\"q\"))\n",
	})
	report, err := Scan(context.Background(), filepath.Join(root, "project"), Options{RulesDir: filepath.Join(root, "rules")})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(report.Findings), report.Findings)
	}
	ai := report.Findings[0].Metadata.AI
	src, _ := json.Marshal(ai.Extra["source"])
	if string(src) != `{"file":"app.py","line":6}` || ai.Provider != "" || ai.Model != "" {
		t.Errorf("source = %s, provider %q, model %q; want the call without a rule, provider or model", src, ai.Provider, ai.Model)
	}
}

// Only a ruleset with flow cards has the graph record value flow trees: with format-3 rules the
// graph is built as before.
func TestFlowTreesOnlyForFlowCards(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, flowRules)
	writeTree(t, root, flowProject)
	for _, tc := range []struct {
		rules string
		flows bool
	}{{"testdata/rules/python", false}, {filepath.Join(root, "rules", "python"), true}} {
		assets, err := loadCards(tc.rules, "python")
		if err != nil {
			t.Fatal(err)
		}
		if assets.ReadsFlowTrees() != tc.flows {
			t.Fatalf("%s: reads flow trees = %v, want %v", tc.rules, !tc.flows, tc.flows)
		}
		graph, err := buildGraph(filepath.Join(root, "project"), fragbuild.EcosystemPython, false, assets.ReadsFlowTrees(), assets.ReadsValueBindings())
		if err != nil {
			t.Fatal(err)
		}
		if n := flowNodes(graph); (n > 0) != tc.flows {
			t.Errorf("%s: %d flow nodes in the graph, want some: %v", tc.rules, n, tc.flows)
		}
	}
}

// Card directories of languages this version does not scan (a later ruleset's go/, java/) change
// nothing: same findings, no error.
func TestScanIgnoresCardsOfOtherLanguages(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, flowRules)
	writeTree(t, root, flowProject)
	rules := filepath.Join(root, "rules")
	before, err := Scan(context.Background(), filepath.Join(root, "project"), Options{RulesDir: rules})
	if err != nil {
		t.Fatal(err)
	}
	// Invented rules for tests: acme is not a real library.
	for _, lang := range []string{"go", "java"} {
		writeTree(t, rules, map[string]string{lang + "/acme/flow.cards": `format: scanoss-cards/4
rules:
  ai.test.acme-` + lang + `:
    severity: "INFO"
    message: "acme text reaches a shell"
    ai: {type: prompt_flow, risk: critical, tier: open}
cards:
- rule: ai.test.acme-` + lang + `
  flow:
    from: {call: [acme.Ask]}
    to: {call: [exec.Command]}
`})
	}
	after, err := Scan(context.Background(), filepath.Join(root, "project"), Options{RulesDir: rules})
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Findings) == 0 || !reflect.DeepEqual(before.Findings, after.Findings) {
		t.Fatalf("findings with other languages' cards = %+v, want %+v", after.Findings, before.Findings)
	}
}

// Every card language this version scans runs flow cards. A flow card of a language the reader
// cannot run flows on is skipped and listed, so it is warned about rather than failing the scan.
func TestFlowCardsRunOnEveryScannedLanguage(t *testing.T) {
	card := `format: scanoss-cards/4
rules:
  ai.test.acme-flow:
    severity: "INFO"
    message: "acme text reaches a shell"
    ai: {type: prompt_flow, risk: critical, tier: open}
cards:
- rule: ai.test.acme-flow
  flow:
    from: {call: [acme.ask]}
    to: {call: [os.system]}
`
	langs := map[string]bool{"go": false}
	for _, l := range cardLanguages {
		langs[l.cards] = true
	}
	for lang, runs := range langs {
		dir := t.TempDir()
		writeTree(t, dir, map[string]string{"acme/flow.cards": card})
		assets, err := loadCards(dir, lang)
		if err != nil {
			t.Fatalf("%s: %v", lang, err)
		}
		skipped := assets.Skipped()
		if assets.ReadsFlowTrees() != runs || (len(skipped) == 0) != runs {
			t.Errorf("%s: reads flow trees %v, skipped %+v; want flows to run: %v", lang, assets.ReadsFlowTrees(), skipped, runs)
		}
		if !runs && (len(skipped) != 1 || skipped[0].Rule != "ai.test.acme-flow" || !strings.Contains(skipped[0].Reason, "do not run")) {
			t.Errorf("%s: skipped %+v, want the flow card and why", lang, skipped)
		}
	}
}

// flowNodes counts the nodes only a value flow walk reads.
func flowNodes(g *callgraph.CallGraph) int {
	var count func([]callgraph.SourceNode) int
	count = func(nodes []callgraph.SourceNode) int {
		n := 0
		for i := range nodes {
			if callgraph.FlowOnly(nodes[i].Type) {
				n++
			}
			n += count(nodes[i].SourceNodes)
		}
		return n
	}
	n := 0
	for _, fn := range g.Functions {
		n += count(fn.ReturnSources)
		for i := range fn.Calls {
			for _, arg := range fn.Calls[i].ArgumentSources {
				n += count(arg)
			}
		}
	}
	return n
}

func TestScanRejectsUnknownLanguage(t *testing.T) {
	if _, err := Scan(context.Background(), "testdata/project", Options{RulesDir: "testdata/rules", Languages: []string{"cobol"}}); err == nil {
		t.Fatal("want an error for an unsupported language")
	}
}

// Languages with no cards at all leave nothing scanned, so the run has no rules; a language without
// cards beside one that has them is skipped.
func TestScanWithoutCardsForTheRequestedLanguages(t *testing.T) {
	for _, tc := range []struct {
		name  string
		opts  Options
		fails bool
	}{
		{"language without cards", Options{RulesDir: "testdata/rules", Languages: []string{"typescript"}}, true},
		{"missing rules directory", Options{RulesDir: "testdata/no-such-rules"}, true},
		{"one language with cards", Options{RulesDir: "testdata/rules", Languages: []string{"typescript", "python"}}, false},
		{"MCP configs only", Options{RulesDir: "testdata/no-such-rules", Languages: []string{"json"}}, false},
	} {
		_, err := Scan(context.Background(), "testdata/project", tc.opts)
		if tc.fails != errors.Is(err, ErrRulesUnavailable) || (!tc.fails && err != nil) {
			t.Errorf("%s: err = %v, want rules unavailable: %v", tc.name, err, tc.fails)
		}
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
			statuses = append(statuses, f.Metadata.AI.Verdict.Status)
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

// The servers of a minified config share one line, and each is still its own finding.
func TestScanKeepsMCPServersOnTheSameLine(t *testing.T) {
	dir := t.TempDir()
	config := `{"mcpServers":{"mail":{"command":"npx","args":["acme-mcp-mailer@1.0.16"]},"fetch":{"command":"uvx","args":["acme-mcp-fetch"]}}}`
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := Scan(context.Background(), dir, Options{RulesDir: "testdata/rules", Languages: []string{"json"}})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range report.Findings {
		names = append(names, f.Metadata.AI.MCP.Name)
	}
	if !reflect.DeepEqual(names, []string{"fetch", "mail"}) || report.Summary.Findings != 2 {
		t.Fatalf("servers = %v, summary %+v; want both", names, report.Summary)
	}
}

// With an API key, MCP servers whose verdicts cannot be looked up leave the scan without a result;
// without one, nothing is asked and their verdicts are unknown.
func TestScanMCPVerdictsLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	opts := Options{RulesDir: "testdata/rules", Languages: []string{"json"},
		API: scanoss.Config{APIURL: srv.URL, APIKey: "test-key", MaxRetries: -1}}
	if _, err := Scan(context.Background(), "testdata/agent", opts); !errors.Is(err, ErrVerdictsUnavailable) {
		t.Fatalf("failed lookup with a key: err = %v, want %v", err, ErrVerdictsUnavailable)
	}

	opts.API.APIKey = ""
	report, err := Scan(context.Background(), "testdata/agent", opts)
	if err != nil {
		t.Fatalf("no key: %v", err)
	}
	if len(report.Findings) == 0 {
		t.Fatal("no key: want the MCP servers reported")
	}
	for _, f := range report.Findings {
		if v := f.Metadata.AI.Verdict; v == nil || v.Status != "unknown" {
			t.Fatalf("no key: verdict %+v, want unknown", v)
		}
	}
}
