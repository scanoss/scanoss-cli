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
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/fragbuild"
	engine "github.com/scanoss/reach/vulnreach"

	"github.com/scanoss/scanoss.go/pkg/sbom/depsource"
	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

// fakeAPI answers the application reachability request with respond and keeps what it was sent.
type fakeAPI struct {
	srv     *httptest.Server
	bodies  [][]byte
	headers []http.Header
	// vulns are the vulnerabilities the lookup endpoint knows, by versionless purl; an API
	// without them answers 404 there, as one that does not serve the endpoint does.
	vulns map[string][]fakeVuln
	// lookups are the bodies the lookup endpoint was sent.
	lookups [][]byte
}

// vulnerabilitiesEndpoint is the vulnerability lookup the SDK client posts to.
const vulnerabilitiesEndpoint = "/v3/vulnerabilities/vulnerabilities"

// fakeVuln is one row of the vulnerabilities service: the advisory id and its CVE.
type fakeVuln struct{ ID, CVE string }

func newFakeAPI(t *testing.T, status int, respond func(engine.Request) engine.Response) *fakeAPI {
	t.Helper()
	f := &fakeAPI{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == vulnerabilitiesEndpoint {
			f.lookups = append(f.lookups, body)
			if r.Method != http.MethodPost || f.vulns == nil {
				http.NotFound(w, r)
				return
			}
			f.answerLookup(w, body)
			return
		}
		f.bodies, f.headers = append(f.bodies, body), append(f.headers, r.Header.Clone())
		if r.Method != http.MethodPost || r.URL.Path != ReachabilityEndpoint {
			http.NotFound(w, r)
			return
		}
		if status != http.StatusOK {
			http.Error(w, "boom", status)
			return
		}
		var req engine.Request
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("request body: %v", err)
		}
		_ = json.NewEncoder(w).Encode(respond(req))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// answerLookup answers the vulnerabilities service for the components of body.
func (f *fakeAPI) answerLookup(w http.ResponseWriter, body []byte) {
	var req struct {
		Components []struct{ Purl, Requirement string }
	}
	_ = json.Unmarshal(body, &req)
	var comps []map[string]any
	for _, c := range req.Components {
		var rows []map[string]string
		for _, v := range f.vulns[c.Purl] {
			row := map[string]string{"cve": v.CVE}
			if v.ID != "" {
				row["id"] = v.ID
			}
			rows = append(rows, row)
		}
		comps = append(comps, map[string]any{"purl": c.Purl, "requirement": c.Requirement, "version": c.Requirement, "vulnerabilities": rows})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"components": comps, "status": map[string]string{"status": "SUCCESS", "message": "ok"}})
}

func (f *fakeAPI) client(t *testing.T) *Client {
	t.Helper()
	c, err := NewClient(scanoss.Config{APIURL: f.srv.URL, APIKey: "k3y"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// onlineFixture resolves a testdata project as the command does, with its cards.
func onlineFixture(t *testing.T, name string) (string, Closure, Options) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(root, "requirements.txt"))
	inv, failed := depsource.Inventory(context.Background(), root, depsource.Select(files), depsource.Options{})
	if len(failed) != 0 {
		t.Fatalf("manifests failed: %v", failed)
	}
	cards, err := engine.LoadDir(filepath.Join(root, "cards"))
	if err != nil {
		t.Fatal(err)
	}
	return root, ClosureOf(inv), Options{Cards: cards, MaxChains: 3}
}

func readyDependency(req engine.Request, purl string, advisories ...engine.AdvisoryVerdict) engine.DependencyDTO {
	for _, d := range req.Dependencies {
		if d.Purl == purl {
			return engine.DependencyDTO{Purl: d.Purl, Version: d.Version, Direct: d.Direct, InfoCode: engine.InfoReady, Advisories: advisories}
		}
	}
	return engine.DependencyDTO{Purl: purl, InfoCode: engine.InfoReady, Advisories: advisories}
}

func noInfoDependency(req engine.Request, purl string) engine.DependencyDTO {
	dto := readyDependency(req, purl)
	dto.InfoCode, dto.InfoMessage, dto.Advisories = engine.InfoNoInfo, "no graph for this dependency; answer it locally", []engine.AdvisoryVerdict{}
	return dto
}

// staleDependency is the server's answer for a dependency whose stored graph is older than it
// answers from (scanoss.api min_graph_algo), with the verdicts it gives it, if any.
func staleDependency(req engine.Request, purl string, advisories ...engine.AdvisoryVerdict) engine.DependencyDTO {
	dto := readyDependency(req, purl, advisories...)
	dto.InfoCode = engine.InfoNoInfo
	dto.InfoMessage = "graph_stale: the stored graph (graph-algo-py-41) is older than the oldest graph algorithm this server answers from (graph-algo-py-46); answer it locally"
	if dto.Advisories == nil {
		dto.Advisories = []engine.AdvisoryVerdict{}
	}
	return dto
}

func envelope(code engine.InfoCode, deps ...engine.DependencyDTO) engine.Response {
	return engine.Response{SchemaVersion: engine.RequestSchemaVersion, VulnRulesVersion: "vulnerabilities@v9", Dependencies: deps,
		InfoCode: code, Status: engine.OKStatus(code)}
}

const (
	pyyamlPurl     = "pkg:pypi/pyyaml"
	markupsafePurl = "pkg:pypi/markupsafe"
)

// The server answers every dependency: its verdicts are the report, the summary counts them,
// nothing is analyzed here, and the request holds the closure and the call sites but no source.
func TestAnalyzeOnlineAllReady(t *testing.T) {
	root, closure, opts := onlineFixture(t, "pyproject")
	api := newFakeAPI(t, http.StatusOK, func(req engine.Request) engine.Response {
		// The server has no source: its frames carry none. The project's file and the installed
		// PyYAML are here, a component the closure does not hold is not.
		chain := []engine.Chain{{Target: "yaml.load", Frames: []engine.Frame{
			{Component: "pkg:generic/project", Function: "main.load_config", File: "main.py", Line: 4, CallSiteLine: 6},
			{Component: "pkg:pypi/pyyaml@5.3.1", Function: "yaml.load", File: "yaml/__init__.py", Line: 12, CallSiteLine: 13},
			{Component: "pkg:pypi/elsewhere@1.0", Function: "elsewhere.f", File: "elsewhere/__init__.py", Line: 1},
		}}}
		return envelope(engine.InfoReady,
			readyDependency(req, markupsafePurl, engine.AdvisoryVerdict{Purl: markupsafePurl, Version: "2.0.0", Advisory: "GHSA-test-markupsafe", Verdict: engine.Unreachable}),
			readyDependency(req, pyyamlPurl,
				engine.AdvisoryVerdict{Purl: pyyamlPurl, Version: "5.3.1", Advisory: "GHSA-test-load", Verdict: engine.Reachable, CallChains: chain},
				engine.AdvisoryVerdict{Purl: pyyamlPurl, Version: "5.3.1", Advisory: "GHSA-test-dump", Verdict: engine.Unreachable}))
	})
	report, err := AnalyzeOnline(context.Background(), root, closure, opts, OnlineOptions{Client: api.client(t)})
	if err != nil {
		t.Fatal(err)
	}
	if len(api.bodies) != 1 {
		t.Fatalf("%d requests, want one (a single ecosystem)", len(api.bodies))
	}
	if h := api.headers[0]; h.Get("x-api-key") != "k3y" || !strings.HasPrefix(h.Get("User-Agent"), "scanoss.go/") || h.Get("Content-Type") != "application/json" {
		t.Errorf("headers: %v", h)
	}
	var req engine.Request
	if err := json.Unmarshal(api.bodies[0], &req); err != nil {
		t.Fatal(err)
	}
	if req.SchemaVersion != "1" || !req.IncludeCallChains || req.MaxChainsPerAdvisory != 3 {
		t.Errorf("request: %+v", req)
	}
	if len(req.Dependencies) != 2 || req.Dependencies[0].Purl != markupsafePurl || req.Dependencies[1].Purl != pyyamlPurl || req.Dependencies[1].Version != "5.3.1" {
		t.Errorf("dependencies: %+v", req.Dependencies)
	}
	if req.CallSites == nil || len(req.CallSites.ExternalCalls) == 0 {
		t.Errorf("call sites: %+v", req.CallSites)
	}
	// The fragment carries the lines of the calls it names, as the contract says, and no file:
	// not a comment, not a function that calls nothing.
	for _, source := range []string{"Loads untrusted text", "return str(data)", "def load_config"} {
		if strings.Contains(string(api.bodies[0]), source) {
			t.Errorf("the request carries source (%q)", source)
		}
	}

	got := verdictOf(t, report, "GHSA-test-load")
	if got.Verdict != engine.Reachable || len(got.CallChains) != 1 {
		t.Fatalf("load: %+v", got)
	}
	frames := got.CallChains[0].Frames
	if f := frames[0]; f.Excerpt == nil || !strings.Contains(f.Excerpt.Lines[f.Excerpt.FocusLine-f.Excerpt.StartLine], "yaml.load(") {
		t.Errorf("project frame excerpt: %+v (%s)", f.Excerpt, f.ExcerptUnavailable)
	}
	if f := frames[1]; f.Excerpt == nil || f.Excerpt.FocusLine != 13 {
		t.Errorf("PyYAML frame excerpt: %+v (%s)", f.Excerpt, f.ExcerptUnavailable)
	}
	if f := frames[2]; f.Excerpt != nil || f.ExcerptUnavailable != "no_source" {
		t.Errorf("a component with no source here: %+v", f)
	}
	if report.Summary[engine.Reachable] != 1 || report.Summary[engine.Unreachable] != 2 || len(report.Verdicts) != 3 {
		t.Errorf("summary = %v, verdicts = %+v", report.Summary, report.Verdicts)
	}
	if report.VulnRulesVersion != "vulnerabilities@v9" || report.Online.ServerDependencies != 2 || report.Online.LocalDependencies != 0 || len(report.Graphs) != 0 {
		t.Errorf("rules %q, stats %+v, graphs %+v", report.VulnRulesVersion, report.Online, report.Graphs)
	}
}

// The advisories the API's vulnerability service lists for the pinned versions go to the
// reachability request as known_advisories, keyed by the pinned purl: that is how the server
// learns of an advisory no card covers and records it as demand. A dependency with none is not
// keyed, and the advisory is named by its id, or by its CVE when it has no other.
func TestAnalyzeOnlineSendsKnownAdvisories(t *testing.T) {
	root, closure, opts := onlineFixture(t, "pyproject")
	api := newFakeAPI(t, http.StatusOK, func(req engine.Request) engine.Response {
		return envelope(engine.InfoReady, readyDependency(req, markupsafePurl), readyDependency(req, pyyamlPurl))
	})
	api.vulns = map[string][]fakeVuln{
		pyyamlPurl:     {{ID: "GHSA-uncarded-1", CVE: "CVE-2099-1"}, {CVE: "CVE-2099-2"}, {ID: "GHSA-uncarded-1", CVE: "CVE-2099-1"}},
		markupsafePurl: nil,
	}
	if _, err := AnalyzeOnline(context.Background(), root, closure, opts, OnlineOptions{Client: api.client(t)}); err != nil {
		t.Fatal(err)
	}
	if len(api.bodies) != 1 {
		t.Fatalf("%d reachability requests, want one", len(api.bodies))
	}
	var req engine.Request
	if err := json.Unmarshal(api.bodies[0], &req); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{pyyamlPurl + "@5.3.1": {"CVE-2099-2", "GHSA-uncarded-1"}}
	if !reflect.DeepEqual(req.KnownAdvisories, want) {
		t.Errorf("known_advisories = %v, want %v", req.KnownAdvisories, want)
	}
	// The lookup asks for the pinned versions, and for no more than the closure holds.
	if len(api.lookups) == 0 || !strings.Contains(string(api.lookups[0]), `"requirement":"5.3.1"`) {
		t.Errorf("lookups = %q", api.lookups)
	}
}

// A vulnerability lookup that fails is no reason to fail the run: the request goes without
// known_advisories, as it did before the lookup, and the verdicts are the server's.
func TestAnalyzeOnlineLookupFailureIsNotFatal(t *testing.T) {
	root, closure, opts := onlineFixture(t, "pyproject")
	api := newFakeAPI(t, http.StatusOK, func(req engine.Request) engine.Response {
		return envelope(engine.InfoReady, readyDependency(req, markupsafePurl), readyDependency(req, pyyamlPurl))
	})
	report, err := AnalyzeOnline(context.Background(), root, closure, opts, OnlineOptions{Client: api.client(t)})
	if err != nil {
		t.Fatal(err)
	}
	if len(api.lookups) == 0 {
		t.Error("the lookup was not tried")
	}
	if len(api.bodies) != 1 || strings.Contains(string(api.bodies[0]), "known_advisories") {
		t.Errorf("%d requests, known_advisories sent: %v", len(api.bodies), len(api.bodies) == 1 && strings.Contains(string(api.bodies[0]), "known_advisories"))
	}
	if report.Online.ServerDependencies != 2 {
		t.Errorf("stats = %+v", report.Online)
	}
}

// A dependency the server holds no data for is answered here, from its source, while the other
// keeps the server's verdict; the summary counts the merge. PyYAML is the one analyzed locally,
// so its verdicts are the engine's and the server's (wrong, here) ones for it never show.
func TestAnalyzeOnlineNoInfoAnsweredLocally(t *testing.T) {
	root, closure, opts := onlineFixture(t, "pyproject")
	api := newFakeAPI(t, http.StatusOK, func(req engine.Request) engine.Response {
		dto := noInfoDependency(req, pyyamlPurl)
		dto.NotAffectedVersion = []engine.NotAffectedVersion{{Purl: dto.Purl, Version: dto.Version, Advisory: "server-only"}}
		return envelope(engine.InfoReady,
			readyDependency(req, markupsafePurl, engine.AdvisoryVerdict{Purl: markupsafePurl, Version: "2.0.0", Advisory: "GHSA-test-markupsafe", Verdict: engine.Unreachable}),
			dto)
	})
	report, err := AnalyzeOnline(context.Background(), root, closure, opts, OnlineOptions{Client: api.client(t)})
	if err != nil {
		t.Fatal(err)
	}
	if v := verdictOf(t, report, "GHSA-test-load"); v.Verdict != engine.Reachable || len(v.CallChains) == 0 {
		t.Errorf("load: %+v", v)
	}
	if v := verdictOf(t, report, "GHSA-test-dump"); v.Verdict != engine.Unreachable {
		t.Errorf("dump: %+v", v)
	}
	// The server's answer, not the local one (which would be unknown, markupsafe has no source here).
	if v := verdictOf(t, report, "GHSA-test-markupsafe"); v.Verdict != engine.Unreachable {
		t.Errorf("markupsafe: %+v", v)
	}
	if report.Summary[engine.Reachable] != 1 || report.Summary[engine.Unreachable] != 2 || report.Summary[engine.Unknown] != 0 {
		t.Errorf("summary = %v", report.Summary)
	}
	if len(report.NotAffectedVersion) != 1 || report.NotAffectedVersion[0].Advisory != "GHSA-test-fixed" {
		t.Errorf("not affected by version = %+v", report.NotAffectedVersion)
	}
	// Graphs were built for the dependency answered here only.
	if len(report.Graphs) != 1 || report.Graphs[0].Purl != pyyamlPurl || !report.Graphs[0].Graph {
		t.Errorf("graphs = %+v", report.Graphs)
	}
	if *report.Online != (OnlineStats{ServerDependencies: 1, LocalDependencies: 1}) {
		t.Errorf("stats = %+v", report.Online)
	}
}

// An envelope with no dependencies and NO_INFO sends the whole closure to the local analysis,
// which then answers as offline does.
func TestAnalyzeOnlineEnvelopeNoInfo(t *testing.T) {
	root, closure, opts := onlineFixture(t, "pyproject")
	api := newFakeAPI(t, http.StatusOK, func(engine.Request) engine.Response { return envelope(engine.InfoNoInfo) })
	report, err := AnalyzeOnline(context.Background(), root, closure, opts, OnlineOptions{Client: api.client(t)})
	if err != nil {
		t.Fatal(err)
	}
	offline, err := Analyze(context.Background(), root, closure, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Verdicts) != len(offline.Verdicts) || len(report.Verdicts) == 0 {
		t.Fatalf("verdicts: %+v, offline %+v", report.Verdicts, offline.Verdicts)
	}
	for i, v := range report.Verdicts {
		if v.Advisory != offline.Verdicts[i].Advisory || v.Verdict != offline.Verdicts[i].Verdict {
			t.Errorf("verdict %d: %+v, offline %+v", i, v, offline.Verdicts[i])
		}
	}
	if report.Online.ServerDependencies != 0 || report.Online.LocalDependencies != 2 {
		t.Errorf("stats = %+v", report.Online)
	}
}

// With no fallback the dependencies without data stay unknown, never unreachable, with the
// engine's reason for a dependency without a graph, and nothing is built here for them.
func TestAnalyzeOnlineNoOfflineFallback(t *testing.T) {
	root, closure, opts := onlineFixture(t, "pyproject")
	api := newFakeAPI(t, http.StatusOK, func(req engine.Request) engine.Response {
		return envelope(engine.InfoReady,
			readyDependency(req, markupsafePurl, engine.AdvisoryVerdict{Purl: markupsafePurl, Version: "2.0.0", Advisory: "GHSA-test-markupsafe", Verdict: engine.Unreachable}),
			noInfoDependency(req, pyyamlPurl))
	})
	report, err := AnalyzeOnline(context.Background(), root, closure, opts, OnlineOptions{Client: api.client(t), NoOfflineFallback: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, advisory := range []string{"GHSA-test-load", "GHSA-test-dump"} {
		if v := verdictOf(t, report, advisory); v.Verdict != engine.Unknown || v.Reason != ReasonNoServerData || v.Purl != pyyamlPurl {
			t.Errorf("%s: %+v", advisory, v)
		}
	}
	if report.Summary[engine.Unknown] != 2 || report.Summary[engine.Unreachable] != 1 {
		t.Errorf("summary = %v", report.Summary)
	}
	if len(report.Graphs) != 1 || report.Graphs[0].Graph || !strings.Contains(report.Graphs[0].Reason, "no reachability data") {
		t.Errorf("graphs = %+v", report.Graphs)
	}
	if *report.Online != (OnlineStats{ServerDependencies: 1, WithoutData: 1}) {
		t.Errorf("stats = %+v", report.Online)
	}
}

// A missing graph does not erase the server's version evidence. It also must
// not let a conflicting exclusion suppress an unknown for an applicable card.
func TestAnalyzeOnlineNoInfoExclusions(t *testing.T) {
	fixed := engine.NotAffectedVersion{Purl: pyyamlPurl, Version: "5.3.1", Advisory: "GHSA-test-fixed"}
	unknown := engine.AdvisoryVerdict{Purl: pyyamlPurl, Version: "5.3.1", Advisory: "GHSA-test-load",
		Aliases: []string{"CVE-2099-0001"}, Verdict: engine.Unknown, Reason: ReasonNoServerData}
	for _, tc := range []struct {
		name      string
		mutate    func(*engine.DependencyDTO)
		wantFixed bool
		wantIDs   []string
	}{
		{"fixed-only", nil, true, []string{"GHSA-test-load", "GHSA-test-dump"}},
		{"wrong-pin", func(d *engine.DependencyDTO) {
			d.Version = "5.4"
			d.Advisories = []engine.AdvisoryVerdict{{Purl: d.Purl, Version: d.Version, Advisory: "foreign", Verdict: engine.Reachable}}
		}, false, []string{"GHSA-test-load", "GHSA-test-dump"}},
		{"foreign-and-conflicting", func(d *engine.DependencyDTO) {
			d.NotAffectedVersion = append(d.NotAffectedVersion,
				engine.NotAffectedVersion{Purl: markupsafePurl, Version: d.Version, Advisory: "foreign"},
				engine.NotAffectedVersion{Purl: d.Purl, Version: "5.4", Advisory: "foreign"},
				engine.NotAffectedVersion{Purl: d.Purl, Version: d.Version, Advisory: "GHSA-test-load"},
				engine.NotAffectedVersion{Purl: d.Purl, Version: d.Version, Advisory: "other", Aliases: []string{"CVE-2099-0002"}})
		}, true, []string{"GHSA-test-load", "GHSA-test-dump"}},
		{"mixed", func(d *engine.DependencyDTO) {
			d.Advisories = []engine.AdvisoryVerdict{unknown}
			d.NotAffectedVersion = append(d.NotAffectedVersion,
				engine.NotAffectedVersion{Purl: d.Purl, Version: d.Version, Advisory: "CVE-2099-0001"})
		}, true, []string{"GHSA-test-load"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, closure, opts := onlineFixture(t, "pyproject")
			api := newFakeAPI(t, http.StatusOK, func(req engine.Request) engine.Response {
				dto := noInfoDependency(req, pyyamlPurl)
				dto.NotAffectedVersion = []engine.NotAffectedVersion{fixed}
				if tc.mutate != nil {
					tc.mutate(&dto)
				}
				other := readyDependency(req, markupsafePurl)
				other.NotAffectedVersion = []engine.NotAffectedVersion{fixed} // foreign to this READY row
				return envelope(engine.InfoReady, dto, other)
			})
			report, err := AnalyzeOnline(t.Context(), root, closure, opts, OnlineOptions{Client: api.client(t), NoOfflineFallback: true})
			if err != nil {
				t.Fatal(err)
			}
			var want []engine.NotAffectedVersion
			if tc.wantFixed {
				want = []engine.NotAffectedVersion{fixed}
			}
			if !reflect.DeepEqual(report.NotAffectedVersion, want) {
				t.Errorf("version exclusions = %+v, want %+v", report.NotAffectedVersion, want)
			}
			if len(report.Verdicts) != len(tc.wantIDs) || report.Summary[engine.Unknown] != len(tc.wantIDs) {
				t.Errorf("unexpected verdicts: %+v", report.Verdicts)
			}
			for _, id := range tc.wantIDs {
				v := verdictOf(t, report, id)
				if v.Verdict != engine.Unknown || v.Reason != ReasonNoServerData || v.Version != fixed.Version {
					t.Errorf("unexpected %s verdict: %+v", id, v)
				}
			}
			if *report.Online != (OnlineStats{ServerDependencies: 1, WithoutData: 1}) ||
				len(report.Graphs) != 1 || report.Graphs[0].Graph || report.Graphs[0].Version != fixed.Version {
				t.Errorf("stats %+v, graphs %+v", report.Online, report.Graphs)
			}
		})
	}
}

// The API can exclude a version even when no dependency has a usable graph.
func TestAnalyzeOnlineOnlyVersionEvidence(t *testing.T) {
	root, closure, opts := onlineFixture(t, "pyproject")
	opts.Cards = nil
	fixed := engine.NotAffectedVersion{Purl: pyyamlPurl, Version: "5.3.1", Advisory: "GHSA-test-fixed"}
	api := newFakeAPI(t, http.StatusOK, func(req engine.Request) engine.Response {
		dto := noInfoDependency(req, pyyamlPurl)
		dto.NotAffectedVersion = []engine.NotAffectedVersion{fixed}
		return envelope(engine.InfoNoInfo, dto, noInfoDependency(req, markupsafePurl))
	})
	report, err := AnalyzeOnline(t.Context(), root, closure, opts, OnlineOptions{Client: api.client(t), NoOfflineFallback: true})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(report.NotAffectedVersion, []engine.NotAffectedVersion{fixed}) ||
		len(report.Verdicts) != 0 || *report.Online != (OnlineStats{WithoutData: 2}) {
		t.Errorf("version evidence %+v, verdicts %+v, stats %+v", report.NotAffectedVersion, report.Verdicts, report.Online)
	}
}

// A request the server refuses, and every status but 200, fail the run: a refused request is no
// answer, and a run that treated it as one would read as clean.
func TestAnalyzeOnlineFailures(t *testing.T) {
	root, closure, opts := onlineFixture(t, "pyproject")
	for _, code := range []engine.InfoCode{engine.InfoInvalidRequest, engine.InfoUnsupportedSchema} {
		api := newFakeAPI(t, http.StatusOK, func(engine.Request) engine.Response {
			resp := engine.ErrorResponse(code, "call_sites: required")
			return resp
		})
		_, err := AnalyzeOnline(context.Background(), root, closure, opts, OnlineOptions{Client: api.client(t)})
		if err == nil || !strings.Contains(err.Error(), string(code)) || !strings.Contains(err.Error(), "call_sites: required") {
			t.Errorf("%s: %v", code, err)
		}
	}
	api := newFakeAPI(t, http.StatusForbidden, nil)
	_, err := AnalyzeOnline(context.Background(), root, closure, opts, OnlineOptions{Client: api.client(t)})
	var status *StatusError
	if !errors.As(err, &status) || status.StatusCode != http.StatusForbidden || !strings.Contains(err.Error(), "API key") {
		t.Errorf("403: %v", err)
	}
	api.srv.Close()
	if _, err := AnalyzeOnline(context.Background(), root, closure, opts, OnlineOptions{Client: api.client(t)}); err == nil {
		t.Error("network failure was not an error")
	}
}

// A request over the plain limit goes as gzip and carries the same request; a server that does
// not take gzip gets it again uncompressed, and any other status is final.
func TestReachabilityGzip(t *testing.T) {
	req := &engine.Request{SchemaVersion: engine.RequestSchemaVersion, IncludeCallChains: true}
	plain, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name          string
		maxPlainBytes int
		gzipStatus    int // what the server answers a gzip request
		encodings     []string
		wantStatus    int // of the error, 0 for an answer
	}{
		{"at the limit", len(plain), http.StatusOK, []string{""}, 0},
		{"over the limit", len(plain) - 1, http.StatusOK, []string{"gzip"}, 0},
		{"reads gzip as JSON", len(plain) - 1, http.StatusBadRequest, []string{"gzip", ""}, 0},
		{"refuses the encoding", len(plain) - 1, http.StatusUnsupportedMediaType, []string{"gzip", ""}, 0},
		{"too large even as gzip", len(plain) - 1, http.StatusRequestEntityTooLarge, []string{"gzip"}, http.StatusRequestEntityTooLarge},
		{"quota", len(plain) - 1, http.StatusTooManyRequests, []string{"gzip"}, http.StatusTooManyRequests},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var encodings []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				encoding := r.Header.Get("Content-Encoding")
				encodings = append(encodings, encoding)
				var body io.Reader = r.Body
				if encoding == "gzip" {
					if tc.gzipStatus != http.StatusOK {
						http.Error(w, "no", tc.gzipStatus)
						return
					}
					zr, err := gzip.NewReader(r.Body)
					if err != nil {
						t.Errorf("gzip body: %v", err)
						return
					}
					body = zr
				}
				if got, err := io.ReadAll(body); err != nil || !bytes.Equal(got, plain) {
					t.Errorf("the server read %q, %v, want %q", got, err, plain)
				}
				_ = json.NewEncoder(w).Encode(engine.Response{SchemaVersion: engine.RequestSchemaVersion, InfoCode: engine.InfoReady})
			}))
			defer srv.Close()
			c, err := NewClient(scanoss.Config{APIURL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			c.maxPlainBytes = tc.maxPlainBytes
			resp, err := c.Reachability(context.Background(), req)
			var status *StatusError
			switch {
			case tc.wantStatus == 0 && (err != nil || resp.InfoCode != engine.InfoReady):
				t.Errorf("answer %+v, %v", resp, err)
			case tc.wantStatus != 0 && (!errors.As(err, &status) || status.StatusCode != tc.wantStatus):
				t.Errorf("error %v, want status %d", err, tc.wantStatus)
			}
			if !reflect.DeepEqual(encodings, tc.encodings) {
				t.Errorf("encodings sent %q, want %q", encodings, tc.encodings)
			}
		})
	}
}

// The default endpoint needs a key; a custom one may run keyless.
func TestNewClientKey(t *testing.T) {
	if _, err := NewClient(scanoss.Config{}); !errors.Is(err, ErrAPIKeyRequired) {
		t.Errorf("default endpoint without key: %v", err)
	}
	if _, err := NewClient(scanoss.Config{APIURL: "http://localhost:5443/"}); err != nil {
		t.Errorf("custom endpoint without key: %v", err)
	}
}

// A dependency the server's graph is stale for is analyzed here, exactly as one it has no graph
// for: the local verdicts are the report's.
func TestAnalyzeOnlineStaleGraphAnsweredLocally(t *testing.T) {
	root, closure, opts := onlineFixture(t, "pyproject")
	api := newFakeAPI(t, http.StatusOK, func(req engine.Request) engine.Response {
		return envelope(engine.InfoReady,
			readyDependency(req, markupsafePurl, engine.AdvisoryVerdict{Purl: markupsafePurl, Version: "2.0.0", Advisory: "GHSA-test-markupsafe", Verdict: engine.Unreachable}),
			staleDependency(req, pyyamlPurl, engine.AdvisoryVerdict{Purl: pyyamlPurl, Version: "5.3.1", Advisory: "GHSA-test-load", Verdict: engine.Unknown, Reason: ReasonServerGraphStale}))
	})
	report, err := AnalyzeOnline(context.Background(), root, closure, opts, OnlineOptions{Client: api.client(t)})
	if err != nil {
		t.Fatal(err)
	}
	if v := verdictOf(t, report, "GHSA-test-load"); v.Verdict != engine.Reachable || len(v.CallChains) == 0 {
		t.Errorf("load: %+v, want the local reachable verdict", v)
	}
	if v := verdictOf(t, report, "GHSA-test-dump"); v.Verdict != engine.Unreachable {
		t.Errorf("dump: %+v", v)
	}
	if len(report.Graphs) != 1 || report.Graphs[0].Purl != pyyamlPurl || !report.Graphs[0].Graph {
		t.Errorf("graphs = %+v", report.Graphs)
	}
	if *report.Online != (OnlineStats{ServerDependencies: 1, LocalDependencies: 1}) {
		t.Errorf("stats = %+v", report.Online)
	}
}

// With no fallback a stale dependency stays unknown with reason graph_stale, whether the server
// listed its advisories or not, and the report says the server's graph is outdated.
func TestAnalyzeOnlineNoOfflineFallbackStaleGraph(t *testing.T) {
	for _, withAdvisories := range []bool{false, true} {
		root, closure, opts := onlineFixture(t, "pyproject")
		api := newFakeAPI(t, http.StatusOK, func(req engine.Request) engine.Response {
			var advisories []engine.AdvisoryVerdict
			if withAdvisories {
				for _, id := range []string{"GHSA-test-load", "GHSA-test-dump"} {
					advisories = append(advisories, engine.AdvisoryVerdict{Purl: pyyamlPurl, Version: "5.3.1", Advisory: id, Verdict: engine.Unknown, Reason: ReasonServerGraphStale})
				}
			}
			return envelope(engine.InfoReady,
				readyDependency(req, markupsafePurl, engine.AdvisoryVerdict{Purl: markupsafePurl, Version: "2.0.0", Advisory: "GHSA-test-markupsafe", Verdict: engine.Unreachable}),
				staleDependency(req, pyyamlPurl, advisories...))
		})
		report, err := AnalyzeOnline(context.Background(), root, closure, opts, OnlineOptions{Client: api.client(t), NoOfflineFallback: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, advisory := range []string{"GHSA-test-load", "GHSA-test-dump"} {
			if v := verdictOf(t, report, advisory); v.Verdict != engine.Unknown || v.Reason != ReasonServerGraphStale {
				t.Errorf("server advisories %v: %s: %+v", withAdvisories, advisory, v)
			}
		}
		if len(report.Graphs) != 1 || report.Graphs[0].Graph || !strings.HasPrefix(report.Graphs[0].Reason, "graph outdated on server (") ||
			!strings.Contains(report.Graphs[0].Reason, "graph-algo-py-46") {
			t.Errorf("server advisories %v: graphs = %+v", withAdvisories, report.Graphs)
		}
		out, err := Render(report, FormatTable, "")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(out, "graph outdated on server") < 3 { // both advisory rows and the graph line
			t.Errorf("server advisories %v: the table does not say the server's graph is outdated:\n%s", withAdvisories, out)
		}
		if *report.Online != (OnlineStats{ServerDependencies: 1, WithoutData: 1}) {
			t.Errorf("stats = %+v", report.Online)
		}
	}
}

func TestOnlineNPMCopyMismatch(t *testing.T) {
	closure := fixtureClosure(t, "testdata/closure/npm-nested")
	v := engine.AdvisoryVerdict{Purl: "pkg:npm/qs", Version: "2.4.2", Advisory: "GHSA-test", Verdict: engine.Conditional, Reason: engine.ReasonConditionsNotMet,
		Targets:    []engine.TargetStatus{{Role: engine.RoleTrigger, Reachability: "reachable"}},
		CallChains: []engine.Chain{{Frames: []engine.Frame{{Component: "pkg:npm/express@4.12.4"}, {Component: "pkg:npm/qs@2.4.2"}}}}}
	api := newFakeAPI(t, http.StatusOK, func(req engine.Request) engine.Response {
		return envelope(engine.InfoReady, readyDependency(req, v.Purl, v))
	})
	report, err := AnalyzeOnline(context.Background(), "testdata/closure/npm-nested", closure, Options{}, OnlineOptions{Client: api.client(t), NoOfflineFallback: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.NPMCopyMismatches) != 1 || report.NPMCopyMismatches[0].LockedVersion != "2.2.4" || report.Summary[engine.Conditional] != 1 {
		t.Fatalf("evidence: %+v", report)
	}
	table, _, _ := strings.Cut(renderTable(report), "\n\n")
	if !strings.Contains(table, triggerOnlyNote) || !strings.Contains(table, v.Reason) || strings.Contains(table, "a chain reaches") {
		t.Errorf("unexpected explanation: %s", table)
	}
}

// Hold the server graph and card constant. Only the client's access to the
// pinned Go types changes, before its call sites cross the JSON boundary.
func TestAnalyzeOnlineGoSourceEvidence(t *testing.T) {
	const module = "github.com/golang-jwt/jwt/v5"
	const version = "v5.2.1"
	const declarations = `package jwt
type Parser struct{}
type MapClaims map[string]any
func NewParser() *Parser { return &Parser{} }
func (*Parser) ParseUnverified(string, MapClaims) (any, []string, error) { return nil, nil, nil }
func (*Parser) ParseWithClaims(string, MapClaims, any) (any, error) { return nil, nil }
`
	key := engine.ComponentKey{Purl: "pkg:golang/" + module, Version: version}
	closure := Closure{Dependencies: []appreach.Dependency{{Purl: key.Purl, Version: version, Direct: true}}}
	fixtures := filepath.Join("testdata", "e2e-real")
	cards, err := engine.LoadDir(filepath.Join(fixtures, "cards", "go", "golang", "github.com", "golang-jwt", "jwt"))
	if err != nil {
		t.Fatal(err)
	}
	server := Located{Dir: t.TempDir(), ImportPath: module, Version: version}
	put(t, filepath.Join(server.Dir, "parser.go"), declarations)
	fragment, err := dependencyFragment(fragbuild.EcosystemGo, key, server, false)
	if err != nil {
		t.Fatal(err)
	}
	api := newFakeAPI(t, http.StatusOK, func(req engine.Request) engine.Response {
		report, err := engine.Analyze(t.Context(), engine.Input{
			Dependencies: req.Dependencies, CallSites: req.CallSites, Cards: cards,
			Fragments: map[engine.ComponentKey]engine.Fragment{key: fragment},
		})
		if err != nil {
			t.Errorf("analyze client request: %v", err)
			return engine.Response{}
		}
		return envelope(engine.InfoReady, readyDependency(req, key.Purl, report.Verdicts...))
	})
	api.vulns = map[string][]fakeVuln{key.Purl: {{ID: "GO-2025-3553"}}}
	online := OnlineOptions{Client: api.client(t), NoOfflineFallback: true}

	for _, project := range []string{"go-jwt5", "go-jwt5-chained"} {
		for _, tc := range []struct {
			name, vendor string
			cache        bool
			want         engine.Verdict
			reason       string
		}{
			{"empty", "", false, engine.Unknown, appreach.ReasonUnresolvedDispatch},
			{"stale-vendor", "v5.2.0", false, engine.Unknown, appreach.ReasonUnresolvedDispatch},
			{"vendor", version, false, engine.Reachable, ""},
			{"cache", "", true, engine.Reachable, ""},
		} {
			t.Run(project+"/"+tc.name, func(t *testing.T) {
				root, cache := t.TempDir(), t.TempDir()
				for _, name := range []string{"main.go", "go.mod"} {
					data, err := os.ReadFile(filepath.Join(fixtures, "projects", project, name))
					if err != nil {
						t.Fatal(err)
					}
					put(t, filepath.Join(root, name), string(data))
				}
				if tc.cache {
					put(t, filepath.Join(cache, module+"@"+version, "parser.go"), declarations)
				}
				if tc.vendor != "" {
					put(t, filepath.Join(root, "vendor", "modules.txt"), "# "+module+" "+tc.vendor+"\n")
					put(t, filepath.Join(root, "vendor", module, "parser.go"), declarations)
				}
				opts := Options{Cards: cards, Sources: SourceOptions{GoModCache: cache}}
				report, err := AnalyzeOnline(t.Context(), root, closure, opts, online)
				if err != nil {
					t.Fatal(err)
				}
				got := verdictOf(t, report, "GO-2025-3553")
				if got.Verdict != tc.want || got.Reason != tc.reason {
					t.Fatalf("got %s/%s, want %s/%s", got.Verdict, got.Reason, tc.want, tc.reason)
				}
			})
		}
	}
}
