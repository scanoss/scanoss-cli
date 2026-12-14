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
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/scanoss/scanoss.go/pkg/rulesets"
	"github.com/scanoss/scanoss.go/pkg/sbom"
	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

// A served ruleset is reported as crypto-finder reports one: remote, with the release payload's
// hash and the lease, and the same whether it came from the network or the cache.
func TestRemoteRuleset(t *testing.T) {
	expires := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	want := sbom.AIRuleset{Source: "remote", Name: "ai", Version: "v0.0.3", ChecksumSHA256: "c04a",
		Lease: &sbom.AIRulesetLease{ExpiresAt: expires, SigningKeyID: "srv-2026-11"}}
	for _, from := range []rulesets.Source{rulesets.SourceNetwork, rulesets.SourceCache} {
		rs := &rulesets.Ruleset{Name: "ai", Version: "v0.0.3", Source: from,
			Lease: rulesets.Lease{PayloadSHA256: "c04a", ExpiresAt: expires, SigningKeyID: "srv-2026-11"}}
		if got := remoteRuleset(rs); !reflect.DeepEqual(got, want) {
			t.Errorf("from %s: got %+v, want %+v", from, got, want)
		}
	}
}

// Without a rules directory the rules are leased with the key, so a scan without one has no rules
// and makes no request.
func TestScanWithoutRulesOrKey(t *testing.T) {
	_, err := Scan(context.Background(), "testdata/project", Options{API: scanoss.Config{APIURL: "http://127.0.0.1:1"}})
	if !errors.Is(err, ErrAPIKeyRequired) || !errors.Is(err, ErrRulesUnavailable) {
		t.Fatalf("got %v, want %v", err, ErrAPIKeyRequired)
	}
}

// A local rules directory is reported with its checksum.
func TestScanReportsLocalRules(t *testing.T) {
	report, err := Scan(context.Background(), "testdata/project", Options{RulesDir: "testdata/rules"})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Rules) != 1 || report.Rules[0] != localRuleset("testdata/rules") {
		t.Fatalf("rules = %+v", report.Rules)
	}
}

// A cancelled scan stops before matching any language.
func TestScanCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Scan(ctx, "testdata/project", Options{RulesDir: "testdata/rules", Languages: []string{"python"}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want %v", err, context.Canceled)
	}
}

// Ruleset requests carry the caller's product and the scanoss.go/<version> token the API picks a
// readable ruleset by.
func TestRulesetRequestsSendUserAgent(t *testing.T) {
	var mu sync.Mutex
	var agents []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		agents = append(agents, r.Header.Get("User-Agent"))
		mu.Unlock()
		http.Error(w, `{"status":"error","error":{"code":"RULESET_NOT_FOUND","message":"none"}}`, http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	api := scanoss.Config{APIURL: srv.URL, APIKey: "k", UserAgent: "example-app/1.0.0"}
	_, err := loadRules(context.Background(), Options{API: api, CacheDir: t.TempDir(), NoCache: true})
	if !errors.Is(err, ErrRulesUnavailable) {
		t.Fatalf("got %v, want %v", err, ErrRulesUnavailable)
	}
	want := scanoss.UserAgent("example-app/1.0.0")
	if len(agents) == 0 {
		t.Fatal("no ruleset request")
	}
	for _, ua := range agents {
		if ua != want {
			t.Errorf("User-Agent %q, want %q", ua, want)
		}
	}
}
