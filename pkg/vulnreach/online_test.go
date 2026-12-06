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
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	engine "github.com/scanoss/reach/vulnreach"

	"github.com/scanoss/scanoss.go/pkg/sbom/depsource"
	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

// fakeAPI answers the application reachability request with respond and keeps what it was sent.
type fakeAPI struct {
	srv     *httptest.Server
	bodies  [][]byte
	headers []http.Header
}

func newFakeAPI(t *testing.T, status int, respond func(engine.Request) engine.Response) *fakeAPI {
	t.Helper()
	f := &fakeAPI{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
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
		chain := []engine.Chain{{Target: "yaml.load", Frames: []engine.Frame{{Name: "main.load_config"}, {Name: "yaml.load"}}}}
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

	if got := verdictOf(t, report, "GHSA-test-load"); got.Verdict != engine.Reachable || len(got.CallChains) != 1 {
		t.Errorf("load: %+v", got)
	}
	if report.Summary[engine.Reachable] != 1 || report.Summary[engine.Unreachable] != 2 || len(report.Verdicts) != 3 {
		t.Errorf("summary = %v, verdicts = %+v", report.Summary, report.Verdicts)
	}
	if report.VulnRulesVersion != "vulnerabilities@v9" || report.Online.ServerDependencies != 2 || report.Online.LocalDependencies != 0 || len(report.Graphs) != 0 {
		t.Errorf("rules %q, stats %+v, graphs %+v", report.VulnRulesVersion, report.Online, report.Graphs)
	}
}

// A dependency the server holds no data for is answered here, from its source, while the other
// keeps the server's verdict; the summary counts the merge. PyYAML is the one analyzed locally,
// so its verdicts are the engine's and the server's (wrong, here) ones for it never show.
func TestAnalyzeOnlineNoInfoAnsweredLocally(t *testing.T) {
	root, closure, opts := onlineFixture(t, "pyproject")
	api := newFakeAPI(t, http.StatusOK, func(req engine.Request) engine.Response {
		return envelope(engine.InfoReady,
			readyDependency(req, markupsafePurl, engine.AdvisoryVerdict{Purl: markupsafePurl, Version: "2.0.0", Advisory: "GHSA-test-markupsafe", Verdict: engine.Unreachable}),
			noInfoDependency(req, pyyamlPurl))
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
	if len(report.NotAffectedVersion) != 1 {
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

// The default endpoint needs a key; a custom one may run keyless.
func TestNewClientKey(t *testing.T) {
	if _, err := NewClient(scanoss.Config{}); !errors.Is(err, ErrAPIKeyRequired) {
		t.Errorf("default endpoint without key: %v", err)
	}
	if _, err := NewClient(scanoss.Config{APIURL: "http://localhost:5443/"}); err != nil {
		t.Errorf("custom endpoint without key: %v", err)
	}
}
