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

// Package aiusage reports AI usage in source code: it builds each language's call graph with
// reach, projects it as a graph fragment and matches the AI cards against it. MCP servers come
// from the MCP client configs in the tree (package mcp).
package aiusage

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/cardmatch"
	"github.com/scanoss/reach/fragbuild"
	"github.com/scanoss/reach/javaruntime"
	"github.com/scanoss/reach/skip"

	aicontracts "github.com/scanoss/scanoss.go/pkg/aiusage/contracts"
	"github.com/scanoss/scanoss.go/pkg/aiusage/mcp"
	"github.com/scanoss/scanoss.go/pkg/sbom"
	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

// MetadataKey is the rule block AI cards carry their metadata in.
const MetadataKey = "ai"

// Options select the rules and languages of a scan.
type Options struct {
	// RulesDir holds the card files, one directory per card language (python/, javascript/). When
	// set, nothing is downloaded; when empty, the ruleset is leased from the API with API's key.
	RulesDir string
	// API is the SCANOSS API rulesets are leased from and MCP verdicts are looked up with.
	API scanoss.Config
	// Ruleset is the ruleset to download, name@version (default DefaultRuleset).
	Ruleset string
	// CacheDir is where downloaded rulesets are cached (default rulesets.DefaultCacheDir()).
	CacheDir string
	// NoCache downloads the ruleset again and refreshes the cache.
	NoCache bool
	// MaxStale is how old a cached ruleset may be when the API is unreachable (default 30 days,
	// at most 90).
	MaxStale time.Duration
	// Strict fails when the API is unreachable instead of using an expired cached ruleset.
	Strict bool
	// Languages are the languages to scan: python, javascript, typescript, and json for MCP
	// client configs. Empty scans every card language the rules hold and the MCP configs.
	Languages []string
	// IncludeTests also scans test files.
	IncludeTests bool
	// Reachability decides for each finding whether it runs from an entry point.
	Reachability bool
	// Vulnerabilities judges the packages MCP servers launch in place of a client built from API.
	Vulnerabilities scanoss.VulnerabilityAPI
}

// languageJSON selects the MCP client configs.
const languageJSON = "json"

// cardLanguages maps a language name to the card directory and call-graph ecosystem it uses.
var cardLanguages = map[string]struct{ cards, ecosystem string }{
	"python":     {"python", fragbuild.EcosystemPython},
	"javascript": {"javascript", fragbuild.EcosystemNode},
	"typescript": {"javascript", fragbuild.EcosystemNode},
}

// Scan reports the AI usage under target. Rules come from Options.RulesDir or are leased from the
// API; an error that leaves the scan without them matches ErrRulesUnavailable. Cancelling ctx stops
// the scan between languages and aborts its requests.
func Scan(ctx context.Context, target string, opts Options) (*sbom.AIUsage, error) {
	root, err := filepath.Abs(target)
	if err != nil {
		return nil, err
	}
	rules, err := loadRules(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer rules.close()
	opts.RulesDir = rules.dir
	langs, withMCP, err := selectLanguages(opts)
	if err != nil {
		return nil, err
	}
	var findings []sbom.AIUsageFinding
	if withMCP {
		found, err := scanMCP(ctx, root, vulnerabilities(opts))
		if err != nil {
			return nil, fmt.Errorf("aiusage: mcp: %w", err)
		}
		findings = append(findings, found...)
	}
	var launched []codeServer
	for _, lang := range langs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		found, servers, skipped, err := scanLanguage(root, lang, opts)
		if err != nil {
			return nil, fmt.Errorf("aiusage: %s: %w", lang, err)
		}
		for _, s := range servers {
			s.index += len(findings)
			launched = append(launched, s)
		}
		findings = append(findings, found...)
		rules.info.SkippedCards += skipped
	}
	if err := judgeCode(ctx, vulnerabilities(opts), findings, launched); err != nil {
		return nil, fmt.Errorf("aiusage: mcp: %w", err)
	}
	report := newReport([]sbom.AIRuleset{rules.info}, findings)
	if opts.Reachability {
		report.Reachability = "enabled"
	}
	return report, nil
}

// selectLanguages returns the card directories to match, each once, and whether to read the MCP
// client configs.
func selectLanguages(opts Options) ([]string, bool, error) {
	seen := map[string]bool{}
	var out []string
	cardsAsked := len(opts.Languages) == 0
	add := func(cards string) {
		if !seen[cards] && isDir(filepath.Join(opts.RulesDir, cards)) {
			seen[cards] = true
			out = append(out, cards)
		}
	}
	withMCP := len(opts.Languages) == 0
	if withMCP {
		for _, l := range cardLanguages {
			add(l.cards)
		}
	}
	for _, name := range opts.Languages {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == languageJSON {
			withMCP = true
			continue
		}
		l, ok := cardLanguages[name]
		if !ok {
			return nil, false, fmt.Errorf("aiusage: unsupported language %q (want python, javascript, typescript or json)", name)
		}
		cardsAsked = true
		add(l.cards)
	}
	// A scan of source code with no card to match would report nothing as if the code were clean.
	if cardsAsked && len(out) == 0 {
		return nil, false, fmt.Errorf("%w: no AI rule cards for the requested languages in %s", ErrRulesUnavailable, opts.RulesDir)
	}
	sort.Strings(out)
	return out, withMCP, nil
}

// scanMCP reports the MCP servers under root. Without an API client their verdicts stay unknown,
// with a warning; a lookup that fails ends the scan, since an unchecked server would read as clean.
func scanMCP(ctx context.Context, root string, api scanoss.VulnerabilityAPI) ([]sbom.AIUsageFinding, error) {
	servers, err := mcp.Find(root)
	if err != nil {
		return nil, err
	}
	if api == nil {
		if n := mcp.Checkable(servers); n > 0 {
			slog.Warn("MCP server verdicts not checked: no API key; they are reported as unknown", "servers", n)
		}
		return mcp.Findings(servers, nil), nil
	}
	verdicts, err := mcp.Judge(ctx, api, servers)
	if err != nil {
		return nil, fmt.Errorf("%w: %w (%d MCP servers could not be checked)", ErrVerdictsUnavailable, err, mcp.Checkable(servers))
	}
	return mcp.Findings(servers, verdicts), nil
}

// codeServer is an MCP server a card finding names, with the index of its finding.
type codeServer struct {
	index  int
	server mcp.Server
}

// judgeCode sets the verdict of each MCP server code launches, as scanMCP does for configs.
func judgeCode(ctx context.Context, api scanoss.VulnerabilityAPI, findings []sbom.AIUsageFinding, launched []codeServer) error {
	if len(launched) == 0 {
		return nil
	}
	servers := make([]mcp.Server, len(launched))
	for i, s := range launched {
		servers[i] = s.server
	}
	var verdicts []mcp.Verdict
	if api == nil {
		if n := mcp.Checkable(servers); n > 0 {
			slog.Warn("MCP server verdicts not checked: no API key; they are reported as unknown", "servers", n)
		}
	} else {
		var err error
		if verdicts, err = mcp.Judge(ctx, api, servers); err != nil {
			return fmt.Errorf("%w: %w (%d MCP servers could not be checked)", ErrVerdictsUnavailable, err, mcp.Checkable(servers))
		}
	}
	for i, s := range launched {
		v := mcp.Verdict{Status: mcp.StatusUnknown}
		if i < len(verdicts) {
			v = verdicts[i]
		}
		mcp.Apply(&findings[s.index].Metadata.AI, s.server, v)
	}
	return nil
}

// serverFields are the ai fields that describe one server: a finding split per server of a
// multi-server config sets them from its own server.
var serverFields = []string{"command", "command_expr", "args", "url", "url_expr", "name", "full_command", "package", "package_expr", "params_expr", "servers_expr", "connections_expr", "transport_expr", "script"}

// expandServers returns finding once per MCP server its card names, each with its own server,
// or finding alone when it names none.
func expandServers(finding sbom.AIUsageFinding, f *cardmatch.Finding, meta, rule map[string]any) ([]sbom.AIUsageFinding, []mcp.Server) {
	vars := map[string]string{}
	for k, v := range rule {
		if s, ok := v.(string); ok && strings.HasPrefix(s, "$") {
			vars[k] = strings.TrimPrefix(s, "$")
		}
	}
	extra := maps.Clone(finding.Metadata.AI.Extra)
	if extra == nil {
		extra = map[string]any{}
	}
	// args holds an expression, not a list, when the matcher read no literal for it.
	if v, ok := extra["args"]; ok && vars["args"] != "" {
		if _, isList := f.Literals[vars["args"]].([]any); !isList {
			delete(extra, "args")
			extra["args_expr"] = v
		}
	}
	finding.Metadata.AI.Extra = extra
	servers := mcp.FromCode(mcp.Code{File: finding.File, Line: finding.Line, Fields: meta, Literals: f.Literals, Vars: vars})
	if len(servers) == 0 {
		return []sbom.AIUsageFinding{finding}, nil
	}
	out := make([]sbom.AIUsageFinding, len(servers))
	for i, s := range servers {
		g := finding
		g.Metadata.AI.Extra = maps.Clone(extra)
		if len(servers) > 1 {
			for _, k := range serverFields {
				delete(g.Metadata.AI.Extra, k)
			}
			for k, v := range map[string]string{"name": s.Name, "command": s.Launcher, "url": s.URL, "transport": s.Transport} {
				if v != "" {
					g.Metadata.AI.Extra[k] = v
				}
			}
		}
		if s.Placeholder {
			delete(g.Metadata.AI.Extra, "url")
		}
		out[i] = g
	}
	return out, servers
}

func scanLanguage(root, cards string, opts Options) ([]sbom.AIUsageFinding, []codeServer, int, error) {
	ecosystem := cardLanguages[cards].ecosystem
	cardsDir := filepath.Join(opts.RulesDir, cards)
	assets, err := loadCards(cardsDir, cards)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("load cards: %w", err)
	}
	ruleMeta, err := loadRuleMetadata(cardsDir)
	if err != nil {
		return nil, nil, 0, err
	}
	graph, err := buildGraph(root, ecosystem, opts.IncludeTests, assets.ReadsFlowTrees())
	if err != nil {
		return nil, nil, 0, err
	}
	export := fragbuild.Build(fragbuild.Input{Graph: graph, Ecosystem: ecosystem, ProjectRoot: root})
	compactInternalEdges(&export)
	raw, err := json.Marshal(export)
	if err != nil {
		return nil, nil, 0, err
	}
	var frag cardmatch.FragmentJSON
	if err := json.Unmarshal(raw, &frag); err != nil {
		return nil, nil, 0, err
	}
	matched, _, err := assets.Match(&frag)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("match cards: %w", err)
	}
	skipped := assets.Skipped()
	warnSkipped(cards, skipped)
	var reach *reachability
	if opts.Reachability || hasCategory(ruleMeta, CategoryAgentTool) {
		reach = newReachability(root, ecosystem, graph)
	}
	out := make([]sbom.AIUsageFinding, 0, len(matched))
	var servers []codeServer
	for _, f := range matched {
		meta := typedMetadata(f.MetadataFields(), ruleMeta[f.RuleID])
		resolveModel(meta, ruleMeta[f.RuleID], f.Constants)
		if meta["type"] == CategoryPromptFlow {
			flowEnds(meta, f, ruleMeta)
		}
		finding, err := newFinding(f.RuleID, f.File, f.Line, meta)
		if err != nil {
			return nil, nil, 0, err
		}
		switch {
		case finding.Category == CategoryAgentTool:
			// The call is only an agent tool finding when a tool runs it.
			entry := reach.toolEntry(f.Caller)
			if entry == nil {
				continue
			}
			finding.Reachability, finding.EntryPoint = sbom.AIReachable, entry
		case opts.Reachability:
			v := reach.of(f.Caller)
			finding.Reachability, finding.EntryPoint = v.status, v.entry
		}
		for _, st := range f.Flow {
			finding.Flow = append(finding.Flow, sbom.AIFlowStep{File: filepath.ToSlash(st.File), Line: st.Line, Kind: st.Kind, Function: st.Caller})
		}
		if f.FlowTruncated {
			// A flow cut short does not say where it starts, so nor whether it runs.
			finding.FlowTruncated, finding.Reachability, finding.EntryPoint = true, sbom.AIUnknown, nil
		}
		if finding.Category == mcp.Category {
			split, named := expandServers(finding, f, meta, ruleMeta[f.RuleID])
			for i, s := range named {
				servers = append(servers, codeServer{index: len(out) + i, server: s})
			}
			out = append(out, split...)
			continue
		}
		out = append(out, finding)
	}
	return out, servers, len(skipped), nil
}

// loadCards loads the cards of one card language. A card this version cannot read is left out
// (Assets.Skipped) so a newer ruleset still runs its other cards.
func loadCards(cardsDir, cards string) (*cardmatch.Assets, error) {
	return cardmatch.Load("", cardsDir, "", cardmatch.Options{
		MetadataKey:  MetadataKey,
		LanguageOf:   func(string) string { return cards },
		SkipBadCards: true,
	})
}

// warnSkipped names each card the scan ran without, so a quietly shorter scan is not read as clean.
func warnSkipped(cards string, skipped []cardmatch.SkippedCard) {
	for _, sk := range skipped {
		slog.Warn("AI rule card skipped", "rule", sk.Rule, "file", filepath.ToSlash(filepath.Join(cards, sk.File)), "reason", sk.Reason)
	}
}

// buildGraph parses root; flows also records the value flow trees, which only flow cards read.
func buildGraph(root, ecosystem string, includeTests, flows bool) (*callgraph.CallGraph, error) {
	aicontracts.Install()
	parser := callgraph.NewParserForEcosystem(ecosystem, callgraph.WithIncludeTests(includeTests), callgraph.WithFlowReturns(flows), callgraph.WithValueBindings(true))
	builder := callgraph.NewBuilderForEcosystem(ecosystem, parser)
	patterns := skip.DefaultPatterns()
	if !includeTests {
		// The parser only drops test files by name; test folders need the skip patterns.
		patterns = skip.WithDefaultTestPatterns(patterns)
	}
	builder.SetSkipMatcher(skip.NewMatcher(patterns, true))
	if resolver := callgraph.NewTypeResolverForEcosystem(ecosystem, javaruntime.Config{}); resolver != nil {
		builder.SetTypeResolver(resolver)
	}
	graph, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: root}}, nil)
	if err != nil {
		return nil, fmt.Errorf("build call graph: %w", err)
	}
	return graph, nil
}

// CategoryPromptFlow is model output that reaches a dangerous call.
const CategoryPromptFlow = "prompt_flow"

// flowEnds sets a prompt_flow finding's sink (where its flow ends) and, from the finding the flow
// starts at, its source and that call's provider and model. A truncated flow has no source.
func flowEnds(meta map[string]any, f *cardmatch.Finding, ruleMeta map[string]map[string]any) {
	if n := len(f.Flow); n > 0 && f.Flow[n-1].Kind == "sink" {
		last := f.Flow[n-1]
		meta["sink"] = map[string]any{"file": filepath.ToSlash(last.File), "line": last.Line, "api": last.Call}
	}
	src := f.Source
	if src == nil {
		return
	}
	rule := ruleMeta[src.RuleID]
	from := typedMetadata(src.MetadataFields(), rule)
	resolveModel(from, rule, src.Constants)
	for _, k := range []string{"provider", "model", "model_resolution", "model_expr"} {
		if v, ok := from[k].(string); ok && v != "" {
			meta[k] = v
		}
	}
	source := map[string]any{"file": filepath.ToSlash(src.File), "line": src.Line}
	if src.RuleID != "" { // a call-pattern source has no rule
		source["rule"] = src.RuleID
	}
	if api, ok := from["api"].(string); ok && api != "" {
		source["api"] = api
	}
	meta["source"] = source
}

// CategoryAgentTool is a dangerous call (shell, eval, file write, network) an agent tool runs.
const CategoryAgentTool = "agent_tool"

// hasCategory reports whether a rule of the ruleset reports category.
func hasCategory(ruleMeta map[string]map[string]any, category string) bool {
	for _, meta := range ruleMeta {
		if meta["type"] == category {
			return true
		}
	}
	return false
}

func newFinding(ruleID, file string, line int, meta map[string]any) (sbom.AIUsageFinding, error) {
	// The tier is reported once, on the finding.
	tier, _ := meta["tier"].(string)
	delete(meta, "tier")
	var details sbom.AIDetails
	data, err := json.Marshal(meta)
	if err == nil {
		err = json.Unmarshal(data, &details)
	}
	if err != nil {
		return sbom.AIUsageFinding{}, fmt.Errorf("rule %s: ai block: %w", ruleID, err)
	}
	return sbom.AIUsageFinding{
		RuleID:       ruleID,
		Category:     details.Type,
		Tier:         tier,
		File:         filepath.ToSlash(file),
		Line:         line,
		Reachability: sbom.AIUnknown,
		Metadata:     sbom.AIMetadata{AI: details},
	}, nil
}

// newReport sorts and de-duplicates findings and counts them.
func newReport(rules []sbom.AIRuleset, findings []sbom.AIUsageFinding) *sbom.AIUsage {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return mcpServerName(a) < mcpServerName(b)
	})
	out := &sbom.AIUsage{
		Format:       sbom.AIUsageFormat,
		Rules:        rules,
		Reachability: "disabled",
		Summary:      sbom.AIUsageSummary{ByCategory: map[string]int{}, ByRisk: map[string]int{}},
		Findings:     []sbom.AIUsageFinding{},
	}
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		// Only an identical finding is a duplicate: two calls of one rule on a
		// line (a nested call, the servers of a minified config) are two.
		key, err := json.Marshal(f)
		if err == nil && seen[string(key)] {
			continue
		}
		seen[string(key)] = true
		out.Findings = append(out.Findings, f)
		out.Summary.Findings++
		out.Summary.ByCategory[f.Category]++
		if risk := f.Metadata.AI.Risk; risk != "" {
			out.Summary.ByRisk[risk]++
		}
	}
	return out
}

// mcpServerName is the MCP server a finding reports, "" for any other finding.
func mcpServerName(f sbom.AIUsageFinding) string {
	if f.Metadata.AI.MCP == nil {
		return ""
	}
	return f.Metadata.AI.MCP.Name
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
