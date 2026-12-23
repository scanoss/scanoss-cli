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

package vulnreach

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"

	"github.com/scanoss/reach/appreach"
	engine "github.com/scanoss/reach/vulnreach"
)

// ReasonNoServerData is the reason of an advisory the server had no graph to answer and the
// run did not answer locally (--no-offline-fallback). It is the engine's own reason for a
// dependency without a graph, so reports read the same in both modes.
const ReasonNoServerData = engine.ReasonDependencyWithoutGraph

// ReasonServerGraphStale is the reason of an advisory whose dependency the server holds a graph
// for, but one mined by an older graph algorithm than the server answers from: the server
// answers it NO_INFO, info_message "graph_stale: ...", as if it had no graph. The run analyzes
// it locally like any NO_INFO dependency; with --no-offline-fallback it stays unknown for this
// reason.
const ReasonServerGraphStale = "graph_stale"

// serverGraphStale reports whether the server answered dto NO_INFO because its graph is stale.
func serverGraphStale(dto engine.DependencyDTO) bool {
	return dto.InfoCode == engine.InfoNoInfo && strings.HasPrefix(dto.InfoMessage, ReasonServerGraphStale+":")
}

// OnlineOptions configure AnalyzeOnline.
type OnlineOptions struct {
	// Client sends the request to the SCANOSS API.
	Client *Client
	// NoOfflineFallback keeps the dependencies the server holds no data for unknown, as the
	// server answered, instead of analyzing them on this machine.
	NoOfflineFallback bool
}

// OnlineStats says who answered what.
type OnlineStats struct {
	// ServerDependencies were answered by the SCANOSS API.
	ServerDependencies int `json:"server_dependencies"`
	// LocalDependencies were answered on this machine: the server had no data for them, or
	// no call graph parses their ecosystem.
	LocalDependencies int `json:"local_dependencies"`
	// WithoutData had no server data and were left unknown (--no-offline-fallback).
	WithoutData int `json:"without_server_data,omitempty"`
}

// AnalyzeOnline answers as Analyze does, asking the SCANOSS API first. Per ecosystem it sends
// the pinned closure and the project's call sites (never source) and takes the verdicts of
// every dependency the server answered (info_code READY). The dependencies it holds no data for
// (NO_INFO), those of an ecosystem no call graph parses, and the component copies in the
// project tree (the native group, whose source is never sent) are answered on this machine:
// Analyze runs with Options.Only set to them, so graphs are built for them and for the
// dependencies that lead to them in the whole closure, not for the ones the server answered.
// With OnlineOptions.NoOfflineFallback they stay unknown instead. The summary is counted over
// the merged verdicts.
func AnalyzeOnline(ctx context.Context, root string, closure Closure, opts Options, online OnlineOptions) (*Report, error) {
	if opts.Cards == nil {
		opts.Cards = &engine.CardSet{}
	}
	if opts.Workers <= 0 {
		opts.Workers = 4
	}
	sources := NewSources(root, opts.Sources)
	defer sources.Close()

	var (
		server      []engine.AdvisoryVerdict
		notAffected []engine.NotAffectedVersion
		stats       OnlineStats
		rules       string
		// local are the dependencies this machine answers, noData those of them the server
		// had no data for.
		local  = map[string]bool{}
		noData []engine.DependencyDTO
	)
	groups, ecosystems := groupByEcosystem(closure.Dependencies)
	known := knownAdvisories(ctx, online.Client, closure.Dependencies)
	for _, eco := range ecosystems {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		deps := normalizeGroup(groups[eco])
		if eco == "" || eco == EcosystemNative {
			// No call graph parses these, so the server cannot have one either; or they are
			// copies in the project tree, whose source is the project's and is never sent.
			for _, d := range deps {
				local[d.Purl] = true
				stats.LocalDependencies++
			}
			continue
		}
		resp, err := askGroup(ctx, root, eco, deps, known, sources, opts, online.Client)
		if err != nil {
			return nil, fmt.Errorf("vulnreach: %s: %w", eco, err)
		}
		if resp.VulnRulesVersion != "" && rules != "" && resp.VulnRulesVersion != rules {
			slog.Warn("the server answered with different vulnerability rules versions", "first", rules, "other", resp.VulnRulesVersion)
		}
		rules = cmp.Or(rules, resp.VulnRulesVersion)
		byPin := map[engine.ComponentKey]engine.DependencyDTO{}
		for _, dto := range resp.Dependencies {
			byPin[engine.ComponentKey{Purl: dto.Purl, Version: dto.Version}] = dto
		}
		for _, d := range deps {
			dto, ok := byPin[engine.ComponentKey{Purl: d.Purl, Version: d.Version}]
			if ok && dto.InfoCode == engine.InfoReady {
				stats.ServerDependencies++
				server = append(server, dto.Advisories...)
				notAffected = appendExclusions(notAffected, dto, dto.Advisories)
				continue
			}
			if !ok {
				dto = engine.DependencyDTO{Purl: d.Purl, Version: d.Version, Direct: d.Direct, InfoCode: engine.InfoNoInfo}
			}
			if serverGraphStale(dto) {
				slog.Debug("the server's graph for the dependency is outdated", "dependency", d.Purl+"@"+d.Version, "info_message", dto.InfoMessage)
			} else {
				slog.Debug("the server holds no reachability data for the dependency", "dependency", d.Purl+"@"+d.Version, "info_message", dto.InfoMessage)
			}
			noData = append(noData, dto)
			if online.NoOfflineFallback {
				stats.WithoutData++
			} else {
				local[d.Purl] = true
				stats.LocalDependencies++
			}
		}
	}

	opts.Only = local
	opts.KnownAdvisories = mergeKnown(opts.KnownAdvisories, known)
	report, err := Analyze(ctx, root, closure, opts)
	if err != nil {
		return nil, err
	}
	if online.NoOfflineFallback {
		withoutData(report, noData, opts)
	}
	attachExcerpts(ctx, server, root, closure.Dependencies, sources)
	report.Verdicts = append(report.Verdicts, server...)
	report.NotAffectedVersion = append(report.NotAffectedVersion, notAffected...)
	report.Summary = map[engine.Verdict]int{}
	for _, v := range report.Verdicts {
		report.Summary[v.Verdict]++
	}
	sort.SliceStable(report.Verdicts, func(i, j int) bool {
		a, b := report.Verdicts[i], report.Verdicts[j]
		return cmp.Or(cmp.Compare(a.Purl, b.Purl), cmp.Compare(a.Advisory, b.Advisory)) < 0
	})
	noteNoSink(report, opts.Cards)
	report.checkNPMCopies(closure)
	report.VulnRulesVersion = rules
	report.Online = &stats
	return report, nil
}

// askGroup sends the dependencies of one ecosystem and the project's call sites to the API.
//
// known are the advisories the API lists for the closure, by "purl@version": those of these
// dependencies go as known_advisories, so the server can tell the ones no card covers.
func askGroup(ctx context.Context, root, eco string, deps []appreach.Dependency, known map[string][]string, sources *Sources, opts Options, client *Client) (*engine.Response, error) {
	// The call sites are typed by the dependencies whose source is here, as the offline mode
	// does; only those the cards of this run make worth looking at are located.
	var located []Located
	for _, p := range GraphsNeeded(deps, Select(deps, opts.Cards)) {
		if src, err := sources.Locate(ctx, depByPurl(deps, p)); err == nil {
			located = append(located, src)
		}
	}
	callSites, err := projectCallSites(root, eco, located, opts.IncludeTests)
	if err != nil {
		return nil, err
	}
	if callSites, err = wireCallSites(callSites); err != nil {
		return nil, fmt.Errorf("encode the call sites: %w", err)
	}
	maxChains := opts.MaxChains
	if maxChains > engine.MaxChainsHigh {
		slog.Warn("--max-chains is above what the server keeps", "max", engine.MaxChainsHigh)
		maxChains = engine.MaxChainsHigh
	}
	resp, err := client.Reachability(ctx, &engine.Request{
		SchemaVersion:        engine.RequestSchemaVersion,
		Dependencies:         deps,
		CallSites:            callSites,
		IncludeCallChains:    true,
		MaxChainsPerAdvisory: maxChains,
		KnownAdvisories:      knownOf(deps, known),
	})
	if err != nil {
		return nil, err
	}
	switch resp.InfoCode {
	case engine.InfoInvalidRequest, engine.InfoUnsupportedSchema:
		return nil, fmt.Errorf("the SCANOSS API refused the reachability request (%s): %s", resp.InfoCode, resp.InfoMessage)
	}
	if resp.SchemaVersion != engine.RequestSchemaVersion {
		return nil, fmt.Errorf("the SCANOSS API answered schema version %q, this client speaks %q", resp.SchemaVersion, engine.RequestSchemaVersion)
	}
	return resp, nil
}

// withoutData adds the advisories of the dependencies the server had no data for, unknown. The
// server's own verdicts for them are kept when it gave any; otherwise one is made for each card
// that applies to the dependency, so none reads as clean.
func withoutData(report *Report, deps []engine.DependencyDTO, opts Options) {
	for _, dto := range deps {
		reason, graph := ReasonNoServerData, "no reachability data on the server ("+cmp.Or(dto.InfoMessage, string(dto.InfoCode))+")"
		if serverGraphStale(dto) {
			reason, graph = ReasonServerGraphStale, "graph outdated on server ("+strings.TrimPrefix(dto.InfoMessage, ReasonServerGraphStale+": ")+")"
		}
		report.Graphs = append(report.Graphs, GraphStatus{Purl: dto.Purl, Version: dto.Version, Reason: graph})
		start := len(report.Verdicts)
		report.Verdicts = append(report.Verdicts, dto.Advisories...)
		if len(dto.Advisories) == 0 {
			dep := appreach.Dependency{Purl: dto.Purl, Version: dto.Version, Direct: dto.Direct}
			for _, cand := range Select([]appreach.Dependency{dep}, opts.Cards) {
				for _, c := range append(append([]*engine.Card{}, cand.InRange...), cand.Undecided...) {
					report.Verdicts = append(report.Verdicts, engine.AdvisoryVerdict{Purl: dto.Purl, Version: dto.Version, Direct: dto.Direct,
						Advisory: c.Advisory, Aliases: c.Aliases, Severity: c.Severity, Verdict: engine.Unknown, Reason: reason})
				}
			}
		}
		if dto.InfoCode == engine.InfoNoInfo {
			report.NotAffectedVersion = appendExclusions(report.NotAffectedVersion, dto, report.Verdicts[start:])
		}
	}
	sort.SliceStable(report.Graphs, func(i, j int) bool { return report.Graphs[i].Purl < report.Graphs[j].Purl })
}

// A version exclusion needs no graph. Keep it only for this exact pin, and
// never alongside a verdict (even an unknown) for the same advisory or alias.
func appendExclusions(dst []engine.NotAffectedVersion, dto engine.DependencyDTO, verdicts []engine.AdvisoryVerdict) []engine.NotAffectedVersion {
	if len(dto.NotAffectedVersion) == 0 {
		return dst
	}
	seen := make(map[string]bool)
	for _, v := range verdicts {
		seen[v.Advisory] = true
		for _, alias := range v.Aliases {
			seen[alias] = true
		}
	}
	for _, x := range dto.NotAffectedVersion {
		if x.Purl != dto.Purl || x.Version != dto.Version || x.Advisory == "" {
			continue
		}
		if seen[x.Advisory] || slices.ContainsFunc(x.Aliases, func(id string) bool { return seen[id] }) {
			continue
		}
		dst = append(dst, x)
	}
	return dst
}

// knownAdvisories asks the API for the advisories it lists for the pinned dependencies. The
// answer only adds to the request, so a lookup that fails leaves the run as it was.
func knownAdvisories(ctx context.Context, client *Client, deps []appreach.Dependency) map[string][]string {
	known, err := client.KnownAdvisories(ctx, deps)
	if err != nil {
		slog.Warn("the known advisories of the dependencies are not sent", "error", err)
		return nil
	}
	return known
}

// mergeKnown is the union of the advisories two sources know, per "purl@version".
func mergeKnown(a, b map[string][]string) map[string][]string {
	if len(b) == 0 {
		return a
	}
	out := make(map[string][]string, len(a)+len(b))
	for _, m := range []map[string][]string{a, b} {
		for key, ids := range m {
			for _, id := range ids {
				if !slices.Contains(out[key], id) {
					out[key] = append(out[key], id)
				}
			}
		}
	}
	for key := range out {
		slices.Sort(out[key])
	}
	return out
}

// knownOf keeps the advisories of deps, which the server rejects the request for naming others.
func knownOf(deps []appreach.Dependency, known map[string][]string) map[string][]string {
	var out map[string][]string
	for _, d := range deps {
		key := d.Purl + "@" + d.Version
		if ids := known[key]; len(ids) > 0 {
			if out == nil {
				out = map[string][]string{}
			}
			out[key] = ids
		}
	}
	return out
}
