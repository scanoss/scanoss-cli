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

package scanoss

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	scanossapi "github.com/scanoss/scanoss.api-sdk"
)

// remediationStub answers each request like the API does: a hit for every purl except those
// containing "missing", with that request's own status and a data_as_of whose dates depend on the
// purls it got, so merging across chunks can be checked.
func remediationStub(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/remediation/intelligence" {
			http.NotFound(w, r)
			return
		}
		var comps []Component
		if r.Method == http.MethodGet {
			comps = []Component{{Purl: r.URL.Query().Get("purl"), Requirement: r.URL.Query().Get("requirement")}}
		} else {
			var req componentsRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			comps = req.Components
		}
		for _, c := range comps {
			if strings.Contains(c.Purl, "broken") {
				http.Error(w, "bad chunk", http.StatusBadRequest)
				return
			}
		}
		var entries []string
		hits := 0
		scored := "2026-11-20T00:00:00Z"
		for _, c := range comps {
			echo := fmt.Sprintf(`"purl":%q`, c.Purl)
			if c.Requirement != "" {
				echo += fmt.Sprintf(`,"requirement":%q`, c.Requirement)
			}
			if strings.Contains(c.Purl, "missing") {
				entries = append(entries, `{`+echo+`,"info_code":"COMPONENT_NOT_FOUND","info_message":"not found"}`)
				continue
			}
			if strings.HasPrefix(c.Purl, "pkg:github/psf/requests") {
				// The source fallback: the repository answered with the package published from it.
				hits++
				entries = append(entries, `{`+echo+`,"version":"2.31.0","info_code":"WARNING",`+
					`"info_message":"Showing results for pkg:pypi/requests, published from this source repository",`+
					`"risk":{"band":"watch"}}`)
				continue
			}
			hits++
			if strings.Contains(c.Purl, "old") {
				scored = "2026-10-01T00:00:00Z"
			}
			entries = append(entries, `{`+echo+`,"version":"1.0.0","risk":{"band":"watch"}}`)
		}
		asOf := "null"
		if hits > 0 {
			asOf = fmt.Sprintf(`{"scored_at":%q,"kev_snapshot":"2026-11-01","epss_snapshot":"2026-11-02"}`, scored)
		}
		status := "SUCCESS"
		if hits == 0 {
			status = "ERROR"
		} else if hits < len(comps) {
			status = "PARTIAL_SUCCESS"
		}
		fmt.Fprintf(w, `{"components":[%s],"data_as_of":%s,"status":{"status":%q,"message":"Resolved %d of %d purls"}}`,
			strings.Join(entries, ","), asOf, status, hits, len(comps))
	}))
}

// Over several chunks the batch reads like one request: entries in request order, the status
// counted over every chunk, and data_as_of the oldest date among the hits.
func TestRemediationComponentsMergesChunks(t *testing.T) {
	srv := remediationStub(t)
	defer srv.Close()

	comps := []Component{
		{Purl: "pkg:npm/a@1.0.0"},
		{Purl: "pkg:npm/missing-b@1.0.0"},
		{Purl: "pkg:npm/old-c@1.0.0"},
		{Purl: "pkg:npm/d", Requirement: "1.0.0"},
		{Purl: "pkg:npm/missing-e@1.0.0"},
	}
	client := mustNew(t, Config{APIURL: srv.URL, ChunkSize: 1, Workers: 5})
	got, err := client.Remediation.Components(context.Background(), comps)
	if err != nil {
		t.Fatalf("Components: %v", err)
	}

	if len(got.Components) != len(comps) {
		t.Fatalf("entries = %d, want %d", len(got.Components), len(comps))
	}
	for i, c := range comps {
		if got.Components[i].Purl != c.Purl {
			t.Errorf("entry %d = %q, want %q (request order)", i, got.Components[i].Purl, c.Purl)
		}
	}
	if got.Status.Status != "PARTIAL_SUCCESS" || got.Status.Message != "Resolved 3 of 5 purls" {
		t.Errorf("status = %+v, want PARTIAL_SUCCESS \"Resolved 3 of 5 purls\"", got.Status)
	}
	if got.DataAsOf == nil || got.DataAsOf.ScoredAt == nil {
		t.Fatalf("data_as_of = %+v, want the oldest scored_at", got.DataAsOf)
	}
	if want := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC); !got.DataAsOf.ScoredAt.Equal(want) {
		t.Errorf("data_as_of.scored_at = %v, want %v", got.DataAsOf.ScoredAt, want)
	}
	if _, ok := got.Components[0].Get("risk"); !ok {
		t.Error("a hit lost its payload: no risk key")
	}
	if got.Components[1].InfoCode == nil || *got.Components[1].InfoCode != "COMPONENT_NOT_FOUND" {
		t.Errorf("miss info_code = %v, want COMPONENT_NOT_FOUND", got.Components[1].InfoCode)
	}
}

func TestRemediationComponentsStatusAllOrNone(t *testing.T) {
	srv := remediationStub(t)
	defer srv.Close()
	client := mustNew(t, Config{APIURL: srv.URL, ChunkSize: 1})

	all, err := client.Remediation.Components(context.Background(), Components("pkg:npm/a@1", "pkg:npm/b@1"))
	if err != nil {
		t.Fatalf("Components: %v", err)
	}
	if all.Status.Status != "SUCCESS" {
		t.Errorf("all hits: status = %q, want SUCCESS", all.Status.Status)
	}

	none, err := client.Remediation.Components(context.Background(), Components("pkg:npm/missing-a@1", "pkg:npm/missing-b@1"))
	if err != nil {
		t.Fatalf("Components: %v", err)
	}
	if none.Status.Status != "ERROR" || none.DataAsOf != nil {
		t.Errorf("no hits: status = %q, data_as_of = %+v, want ERROR and none", none.Status.Status, none.DataAsOf)
	}
	if none.Status.Message != "Failed to resolve all 2 purls" {
		t.Errorf("no hits: message = %q, want the API's \"Failed to resolve all 2 purls\"", none.Status.Message)
	}
}

// A source fallback (WARNING with an assessment) is resolved, as the API counts it, and the
// merged batch keeps it under the purl that was asked, naming the package served.
func TestRemediationComponentsSourceFallback(t *testing.T) {
	srv := remediationStub(t)
	defer srv.Close()
	client := mustNew(t, Config{APIURL: srv.URL, ChunkSize: 1})

	comps := Components("pkg:github/psf/requests@v2.31.0", "pkg:npm/a@1", "pkg:npm/missing-b@1")
	got, err := client.Remediation.Components(context.Background(), comps)
	if err != nil {
		t.Fatalf("Components: %v", err)
	}
	if got.Status.Status != "PARTIAL_SUCCESS" || got.Status.Message != "Resolved 2 of 3 purls" {
		t.Errorf("status = %+v, want PARTIAL_SUCCESS \"Resolved 2 of 3 purls\"", got.Status)
	}
	fb := got.Components[0]
	if fb.Purl != "pkg:github/psf/requests@v2.31.0" {
		t.Fatalf("entry 0 purl = %q, want the purl asked", fb.Purl)
	}
	// remediationStub answers like a server without status: the fallback is resolved by its
	// info_code, but names no served package, since info_message is never parsed.
	if alt, ok := ItemAlternative(fb.Status); ok {
		t.Errorf("alternative = %+v, want none from a server without status", alt)
	}
	if fb.Version == nil || *fb.Version != "2.31.0" {
		t.Errorf("served version = %v, want 2.31.0", fb.Version)
	}

	all, err := client.Remediation.Components(context.Background(), Components("pkg:github/psf/requests@v2.31.0", "pkg:npm/a@1"))
	if err != nil {
		t.Fatalf("Components: %v", err)
	}
	if all.Status.Status != "SUCCESS" {
		t.Errorf("hit + fallback: status = %+v, want SUCCESS", all.Status)
	}
}

func TestRemediationStatusCountsLikeTheAPI(t *testing.T) {
	code := func(c scanossapi.InfoCode) *scanossapi.InfoCode { return &c }
	comps := []scanossapi.ComponentRemediationInfo{
		{Purl: "a"},
		{Purl: "b", InfoCode: code(scanossapi.InfoCodeWARNING)},
		{Purl: "c", InfoCode: code(scanossapi.InfoCodeREQUIREMENTNOTMET)},
		{Purl: "d", InfoCode: code(scanossapi.InfoCodeCOMPONENTNOTFOUND)},
		{Purl: "e", InfoCode: code(scanossapi.InfoCodeVERSIONNOTFOUND)},
		{Purl: "f", InfoCode: code(scanossapi.InfoCodeINVALIDPURL)},
	}
	if st := remediationStatus(comps, 0); st.Status != "PARTIAL_SUCCESS" || st.Message != "Resolved 3 of 6 purls" {
		t.Errorf("status = %+v, want PARTIAL_SUCCESS \"Resolved 3 of 6 purls\"", st)
	}
	if st := remediationStatus(comps[:1], 2); st.Status != "PARTIAL_SUCCESS" || st.Message != "Resolved 1 of 3 purls" {
		t.Errorf("with 2 unanswered: status = %+v, want PARTIAL_SUCCESS \"Resolved 1 of 3 purls\"", st)
	}

	// With a per-item status, its code counts, not info_code.
	ok := &scanossapi.ItemStatus{Code: scanossapi.ItemStatusCodeOK}
	failed := &scanossapi.ItemStatus{Code: scanossapi.ItemStatusCodeERROR}
	withStatus := []scanossapi.ComponentRemediationInfo{
		{Purl: "a", Status: ok},
		{Purl: "b", InfoCode: code(scanossapi.InfoCodeCOMPONENTNOTFOUND), Status: ok},
		{Purl: "c", InfoCode: code(scanossapi.InfoCodeWARNING), Status: failed},
		{Purl: "d", InfoCode: code(scanossapi.InfoCodeCOMPONENTNOTFOUND), Status: failed},
	}
	if st := remediationStatus(withStatus, 0); st.Status != "PARTIAL_SUCCESS" || st.Message != "Resolved 2 of 4 purls" {
		t.Errorf("with status: %+v, want PARTIAL_SUCCESS \"Resolved 2 of 4 purls\"", st)
	}
}

// fixedRemediationStub answers each purl with the entry in answers, as is, so a test can mix
// servers that send the per-item status with servers that predate it, or send a broken one. The
// batch status it sends is a placeholder: over several chunks the SDK computes its own.
func fixedRemediationStub(t *testing.T, answers map[string]string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var purls []string
		if r.Method == http.MethodGet {
			purls = []string{r.URL.Query().Get("purl")}
		} else {
			var req componentsRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			for _, c := range req.Components {
				purls = append(purls, c.Purl)
			}
		}
		var entries []string
		for _, p := range purls {
			a, ok := answers[p]
			if !ok {
				t.Errorf("stub asked for %q, which it has no answer for", p)
				http.Error(w, "unexpected purl", http.StatusBadRequest)
				return
			}
			entries = append(entries, a)
		}
		fmt.Fprintf(w, `{"components":[%s],"status":{"status":"SUCCESS","message":"Resolved %d of %d purls"}}`,
			strings.Join(entries, ","), len(entries), len(entries))
	}))
}

// Entries as a server with the per-item status sends them.
const (
	newServerOK = `{"purl":"pkg:npm/a@1","version":"1","status":{"code":"OK"},"risk":{"band":"watch"}}`
	// The message names another package on purpose: the served package comes from data.
	newServerFallback = `{"purl":"pkg:github/psf/requests@v2.31.0","version":"2.31.0",` +
		`"info_code":"WARNING","info_message":"Showing results for pkg:pypi/not-this-one, published from this source repository",` +
		`"status":{"code":"OK","details":[{"severity":"info","code":"SOURCE_FALLBACK",` +
		`"message":"Showing results for pkg:pypi/not-this-one, published from this source repository",` +
		`"data":{"served_purl":"pkg:pypi/requests"}},{"severity":"warning","code":"SOMETHING_NEW","message":"m"}]},` +
		`"risk":{"band":"watch"}}`
	newServerMiss = `{"purl":"pkg:npm/nolib@1","info_code":"COMPONENT_NOT_FOUND","info_message":"Component not found",` +
		`"status":{"code":"ERROR","details":[{"severity":"error","code":"COMPONENT_NOT_FOUND","message":"Component not found"}]}}`
	// Disagreeing on purpose: the status says there is no data.
	newServerDisagrees = `{"purl":"pkg:npm/odd@1","info_code":"WARNING","info_message":"Showing results from version 1",` +
		`"status":{"code":"ERROR","details":[{"severity":"error","code":"VERSION_NOT_FOUND","message":"m"}]}}`
)

// A server that sends the per-item status, read over several chunks: the merged batch status counts
// the status codes, and the source fallback is named by its SOURCE_FALLBACK detail.
func TestRemediationComponentsItemStatus(t *testing.T) {
	srv := fixedRemediationStub(t, map[string]string{
		"pkg:npm/a@1":                     newServerOK,
		"pkg:github/psf/requests@v2.31.0": newServerFallback,
		"pkg:npm/nolib@1":                 newServerMiss,
		"pkg:npm/odd@1":                   newServerDisagrees,
	})
	defer srv.Close()
	client := mustNew(t, Config{APIURL: srv.URL, ChunkSize: 1})

	comps := Components("pkg:npm/a@1", "pkg:github/psf/requests@v2.31.0", "pkg:npm/nolib@1", "pkg:npm/odd@1")
	got, err := client.Remediation.Components(context.Background(), comps)
	if err != nil {
		t.Fatalf("Components: %v", err)
	}
	if got.Status.Status != "PARTIAL_SUCCESS" || got.Status.Message != "Resolved 2 of 4 purls" {
		t.Errorf("status = %+v, want PARTIAL_SUCCESS \"Resolved 2 of 4 purls\"", got.Status)
	}
	fb := got.Components[1]
	if fb.Status == nil || fb.Status.Code != scanossapi.ItemStatusCodeOK {
		t.Fatalf("fallback status = %+v, want OK", fb.Status)
	}
	if alt, ok := ItemAlternative(fb.Status); !ok || alt.Purl != "pkg:pypi/requests" {
		t.Errorf("alternative = %+v, %v; want pkg:pypi/requests", alt, ok)
	}
	for _, i := range []int{0, 2, 3} {
		c := got.Components[i]
		if alt, ok := ItemAlternative(c.Status); ok {
			t.Errorf("%s: alternative %+v, want none", c.Purl, alt)
		}
	}
}

// One batch answered by two servers, one chunk each (a rolling deploy): the chunk without status is
// resolved by info_code, the other by its status, and the merged status counts both. Only the chunk
// with status names a served package.
func TestRemediationComponentsMixedServers(t *testing.T) {
	srv := fixedRemediationStub(t, map[string]string{
		// Older server: no status.
		"pkg:github/psf/requests@v2.31.0": `{"purl":"pkg:github/psf/requests@v2.31.0","version":"2.31.0","info_code":"WARNING",` +
			`"info_message":"Showing results for pkg:pypi/requests, published from this source repository","risk":{"band":"watch"}}`,
		"pkg:npm/old-miss@1": `{"purl":"pkg:npm/old-miss@1","info_code":"COMPONENT_NOT_FOUND","info_message":"Component not found"}`,
		// Newer server.
		"pkg:npm/a@1":   newServerOK,
		"pkg:npm/odd@1": newServerDisagrees,
	})
	defer srv.Close()
	client := mustNew(t, Config{APIURL: srv.URL, ChunkSize: 2, Workers: 1})

	comps := Components("pkg:github/psf/requests@v2.31.0", "pkg:npm/old-miss@1", "pkg:npm/a@1", "pkg:npm/odd@1")
	got, err := client.Remediation.Components(context.Background(), comps)
	if err != nil {
		t.Fatalf("Components: %v", err)
	}
	if got.Status.Status != "PARTIAL_SUCCESS" || got.Status.Message != "Resolved 2 of 4 purls" {
		t.Errorf("status = %+v, want PARTIAL_SUCCESS \"Resolved 2 of 4 purls\"", got.Status)
	}
	wantResolved := []bool{true, false, true, false}
	for i, c := range got.Components {
		if c.Purl != comps[i].Purl {
			t.Fatalf("entry %d = %q, want %q (request order)", i, c.Purl, comps[i].Purl)
		}
		if r := ItemResolved(c.Status, c.InfoCode); r != wantResolved[i] {
			t.Errorf("%s: resolved = %v, want %v", c.Purl, r, wantResolved[i])
		}
	}
	old := got.Components[0]
	if old.Status != nil {
		t.Fatalf("older server entry has a status: %+v", old.Status)
	}
	if alt, ok := ItemAlternative(old.Status); ok {
		t.Errorf("older server fallback: alternative = %+v; want none (info_message is not parsed)", alt)
	}
}

// The single-component endpoint carries the per-item status the same way.
func TestRemediationComponentItemStatus(t *testing.T) {
	srv := fixedRemediationStub(t, map[string]string{"pkg:github/psf/requests@v2.31.0": newServerFallback})
	defer srv.Close()
	client := mustNew(t, Config{APIURL: srv.URL})

	got, err := client.Remediation.Component(context.Background(), Component{Purl: "pkg:github/psf/requests@v2.31.0"})
	if err != nil {
		t.Fatalf("Component: %v", err)
	}
	if len(got.Components) != 1 {
		t.Fatalf("entries = %d, want 1", len(got.Components))
	}
	c := got.Components[0]
	if !ItemResolved(c.Status, c.InfoCode) {
		t.Errorf("status %+v: want resolved", c.Status)
	}
	if alt, ok := ItemAlternative(c.Status); !ok || alt.Purl != "pkg:pypi/requests" {
		t.Errorf("alternative = %+v, %v; want pkg:pypi/requests from served_purl", alt, ok)
	}
}

// Current behaviour, pinned so a change to it is deliberate: a status that does not decode into the
// published types (here a data value that is not a string) fails the decoding of the response it
// came in, as any other malformed field does, so the whole call fails rather than that one entry.
// Unknown detail codes and severities are not malformed and decode fine (see TestItemStatus).
func TestRemediationComponentsMalformedStatus(t *testing.T) {
	srv := fixedRemediationStub(t, map[string]string{
		"pkg:npm/a@1": newServerOK,
		"pkg:npm/bad@1": `{"purl":"pkg:npm/bad@1","version":"1","status":{"code":"OK","details":[` +
			`{"severity":"info","code":"SOMETHING_NEW","message":"m","data":{"count":3}}]},"risk":{"band":"watch"}}`,
	})
	defer srv.Close()
	client := mustNew(t, Config{APIURL: srv.URL, ChunkSize: 1})

	got, err := client.Remediation.Components(context.Background(), Components("pkg:npm/a@1", "pkg:npm/bad@1"))
	if err == nil {
		t.Fatalf("Components = %+v, nil; want a decoding error", got)
	}
	if !strings.Contains(err.Error(), "decoding the remediation response") || !strings.Contains(err.Error(), "status") {
		t.Errorf("err = %v, want a decoding error naming status", err)
	}
	if got != nil {
		t.Errorf("answer = %+v, want none", got)
	}
}

// A chunk that fails while others answer is not dropped silently: the answer comes back with a
// *PartialError naming the components left out, and the status counts them as unresolved.
func TestRemediationComponentsPartialChunkFailure(t *testing.T) {
	srv := remediationStub(t)
	defer srv.Close()
	client := mustNew(t, Config{APIURL: srv.URL, ChunkSize: 1})

	comps := Components("pkg:npm/a@1", "pkg:npm/broken-b@1", "pkg:npm/c@1")
	got, err := client.Remediation.Components(context.Background(), comps)
	var partial *PartialError
	if !errors.As(err, &partial) {
		t.Fatalf("err = %v, want a *PartialError", err)
	}
	if p := partial.Purls(); len(p) != 1 || p[0] != "pkg:npm/broken-b@1" {
		t.Errorf("unanswered = %v, want [pkg:npm/broken-b@1]", p)
	}
	var se *StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusBadRequest {
		t.Errorf("the chunk's *StatusError is not reachable through the PartialError: %v", err)
	}
	if got == nil || len(got.Components) != 2 {
		t.Fatalf("answer = %+v, want the 2 components that were answered", got)
	}
	if got.Components[0].Purl != "pkg:npm/a@1" || got.Components[1].Purl != "pkg:npm/c@1" {
		t.Errorf("order = %s, %s; want a, c", got.Components[0].Purl, got.Components[1].Purl)
	}
	if got.Status.Status != "PARTIAL_SUCCESS" || got.Status.Message != "Resolved 2 of 3 purls" {
		t.Errorf("status = %+v, want PARTIAL_SUCCESS \"Resolved 2 of 3 purls\"", got.Status)
	}

	if _, err := client.Remediation.Components(context.Background(), Components("pkg:npm/broken-x@1")); err == nil || errors.As(err, &partial) {
		t.Errorf("every chunk failed: err = %v, want a plain error, not a *PartialError", err)
	}
}

func TestRemediationComponentSingle(t *testing.T) {
	srv := remediationStub(t)
	defer srv.Close()
	client := mustNew(t, Config{APIURL: srv.URL})

	got, err := client.Remediation.Component(context.Background(), Component{Purl: "pkg:npm/left-pad", Requirement: "1.3.0"})
	if err != nil {
		t.Fatalf("Component: %v", err)
	}
	if len(got.Components) != 1 || got.Status.Message != "Resolved 1 of 1 purls" {
		t.Fatalf("got %+v, want one hit", got)
	}
	if r := got.Components[0].Requirement; r == nil || *r != "1.3.0" {
		t.Errorf("requirement echo = %v, want 1.3.0", r)
	}
}

// The pipeline keeps the remediation layer, merged the same way as the batch method.
func TestPipelineRemediationLayer(t *testing.T) {
	srv := remediationStub(t)
	defer srv.Close()
	client := mustNew(t, Config{APIURL: srv.URL, ChunkSize: 1})

	res, err := client.DecorationPipeline(ServiceRemediation).Run(context.Background(),
		Components("pkg:npm/a@1", "pkg:npm/missing-b@1"))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Remediation == nil || res.Remediation.Response == nil {
		t.Fatalf("no remediation layer: errors %v", res.Errors)
	}
	if got := res.Remediation.Response.Status.Message; got != "Resolved 1 of 2 purls" {
		t.Errorf("status message = %q, want \"Resolved 1 of 2 purls\"", got)
	}
	if !strings.Contains(res.String(), `"remediation"`) {
		t.Error("keyed JSON has no remediation entry")
	}
}

// A caller that asks Remediation Intelligence on another endpoint, with another key, than the rest
// of its run (Earnie) builds a second Client for it: each sends to its own APIURL with its own key.
func TestRemediationOwnEndpointAndKey(t *testing.T) {
	ri := remediationStub(t)
	defer ri.Close()
	var riKey atomic.Value
	keyed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		riKey.Store(r.Header.Get("x-api-key"))
		ri.Config.Handler.ServeHTTP(w, r)
	}))
	defer keyed.Close()
	var scanHits atomic.Int32
	scan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scanHits.Add(1)
		http.NotFound(w, r)
	}))
	defer scan.Close()

	_ = mustNew(t, Config{APIURL: scan.URL, APIKey: "scan-key"})
	riClient := mustNew(t, Config{APIURL: keyed.URL, APIKey: "ri-key"})

	got, err := riClient.Remediation.Components(context.Background(), Components("pkg:npm/a@1"))
	if err != nil {
		t.Fatalf("Components: %v", err)
	}
	if key, _ := riKey.Load().(string); len(got.Components) != 1 || key != "ri-key" || scanHits.Load() != 0 {
		t.Errorf("entries %d, key sent %q, scan endpoint hits %d; want 1, ri-key, 0", len(got.Components), key, scanHits.Load())
	}
}
