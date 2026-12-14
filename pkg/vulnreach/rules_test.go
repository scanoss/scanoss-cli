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
	"strings"
	"testing"
	"time"

	"github.com/scanoss/scanoss.go/pkg/rulesets"
)

// Without a rules directory the run downloads the ruleset, which needs an API key; a
// directory with no valid card is an error, since a run with nothing to match would read as clean.
func TestLoadCards(t *testing.T) {
	if _, _, _, err := LoadCards(context.Background(), Rules{Ruleset: "vuln-cards@latest"}); !IsRulesUnavailable(err) || !strings.Contains(err.Error(), "API key required") {
		t.Errorf("ruleset: %v", err)
	}
	if _, _, _, err := LoadCards(context.Background(), Rules{Dir: t.TempDir()}); !IsRulesUnavailable(err) {
		t.Errorf("empty dir: %v", err)
	}
	if _, _, _, err := LoadCards(context.Background(), Rules{Dir: "testdata/nowhere"}); !IsRulesUnavailable(err) {
		t.Errorf("missing dir: %v", err)
	}
	dir := t.TempDir()
	put(t, dir+"/bad.cards", "format: scanoss-cards/3\nrules:\n  vuln.X:\n    purl: pkg:pypi/x\ncards: []\n")
	if _, _, _, err := LoadCards(context.Background(), Rules{Dir: dir}); !IsRulesUnavailable(err) {
		t.Errorf("only invalid cards: %v", err)
	}
	set, origin, release, err := LoadCards(context.Background(), Rules{Dir: "testdata/pyproject/cards"})
	if err != nil || len(set.Cards) != 4 {
		t.Fatalf("fixture cards: %v", err)
	}
	release()
	if got := origin.String(); got != "from testdata/pyproject/cards" {
		t.Errorf("origin = %q", got)
	}
}

// The origin of downloaded cards says their version and, for a cached copy, how old it is and
// how to download again.
func TestCardsOriginString(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		origin CardsOrigin
		want   string
	}{
		{CardsOrigin{Name: "vuln-cards", Version: "v0.1.54", Source: rulesets.SourceNetwork, FetchedAt: now}, "vuln-cards v0.1.54, downloaded"},
		{CardsOrigin{Name: "vuln-cards", Version: "v0.1.54", Source: rulesets.SourceCache, FetchedAt: now.Add(-3*time.Hour - 10*time.Minute)}, "vuln-cards v0.1.54, cached 3h10m ago; --no-cache downloads again"},
		{CardsOrigin{Name: "vuln-cards", Version: "v0.1.54", Source: rulesets.SourceRevalidated, FetchedAt: now}, "vuln-cards v0.1.54, cached, still the latest"},
		{CardsOrigin{Name: "vuln-cards", Version: "v0.1.50", Source: rulesets.SourceStale, FetchedAt: now.Add(-50 * time.Hour)}, "vuln-cards v0.1.50, cached 50h0m ago; the API is unreachable, so it may not be the latest"},
	}
	for _, c := range cases {
		if got := c.origin.describe(now); got != c.want {
			t.Errorf("describe(%+v) = %q, want %q", c.origin, got, c.want)
		}
	}
}

func TestLoadCardsTimed(t *testing.T) {
	var elapsed CardLoadTimings
	_, _, _, err := LoadCardsTimed(context.Background(), Rules{}, &elapsed)
	if !IsRulesUnavailable(err) || elapsed.Parse != 0 || elapsed.Fetch <= 0 {
		t.Fatalf("failed fetch: %+v, %v", elapsed, err)
	}
	_, _, release, err := LoadCardsTimed(context.Background(), Rules{Dir: "testdata/pyproject/cards"}, &elapsed)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if elapsed.Fetch != 0 || elapsed.Parse <= 0 {
		t.Fatalf("local parse: %+v", elapsed)
	}
}
