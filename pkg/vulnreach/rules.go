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
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	engine "github.com/scanoss/reach/vulnreach"

	"github.com/scanoss/scanoss.go/pkg/rulesets"
	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

// DefaultRuleset is the ruleset a run downloads when Rules.Ruleset is empty.
const DefaultRuleset = "vuln-cards@latest"

// RulesDomain is the API path segment vulnerability rulesets are served under.
const RulesDomain = "vulnerabilities"

// ErrRulesUnavailable is matched by every error that leaves a run without cards.
var ErrRulesUnavailable = rulesets.ErrUnavailable

// Rules choose where the vulnerability cards come from.
type Rules struct {
	// Languages restricts decoding to these card languages. Empty loads all.
	Languages []string
	// Dir is a directory of card files. When set nothing is downloaded.
	Dir string
	// Ruleset is the ruleset to download, name@version (default DefaultRuleset).
	Ruleset string
	// API is the SCANOSS API rulesets are leased from.
	API scanoss.Config
	// CacheDir, NoCache, MaxStale and Strict are as in the rulesets client.
	CacheDir string
	NoCache  bool
	MaxStale time.Duration
	Strict   bool
}

// CardsLatestTTL is how long cached "latest" cards are used before the API is asked whether a
// newer release is out: a release lookup, not a download. Cards change more often than other
// rulesets, and a stale card set gives stale verdicts.
const CardsLatestTTL = time.Hour

// CardsOrigin says where the cards of a run came from: a directory, or a ruleset release and how
// it was obtained.
type CardsOrigin struct {
	Dir       string // the --rules-dir directory, when set
	Name      string
	Version   string // the release, never "latest"
	Source    rulesets.Source
	FetchedAt time.Time

	path string // where the files are on this machine, until the cards are released
}

// String says where the cards came from, for the run's stderr.
func (o CardsOrigin) String() string { return o.describe(time.Now()) }

func (o CardsOrigin) describe(now time.Time) string {
	if o.Dir != "" {
		return "from " + o.Dir
	}
	release := o.Name + " " + o.Version
	age := now.Sub(o.FetchedAt).Round(time.Minute)
	switch o.Source {
	case rulesets.SourceNetwork:
		return release + ", downloaded"
	case rulesets.SourceRevalidated:
		return release + ", cached, still the latest"
	case rulesets.SourceStale:
		return fmt.Sprintf("%s, cached %s ago; the API is unreachable, so it may not be the latest", release, shortDuration(age))
	default:
		return fmt.Sprintf("%s, cached %s ago; --no-cache downloads again", release, shortDuration(age))
	}
}

// shortDuration is d without a trailing zero seconds: 3h10m, not 3h10m0s.
func shortDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		return strings.TrimSuffix(s, "0s")
	}
	return s
}

// LoadCards returns the cards of Rules.Dir, or of the ruleset the API serves (it needs an API
// key), where they came from, and a function that releases what was downloaded. A directory that holds no valid card is an error: a run
// with nothing to match would read as clean.
func LoadCards(ctx context.Context, r Rules) (*engine.CardSet, CardsOrigin, func(), error) {
	return LoadCardsTimed(ctx, r, nil)
}

// CardLoadTimings separates ruleset acquisition (including cache access and
// extraction) from reading, parsing and indexing the card files.
type CardLoadTimings struct {
	Fetch time.Duration
	Parse time.Duration
}

// LoadCardsTimed behaves as LoadCards and records elapsed time even on failure.
func LoadCardsTimed(ctx context.Context, r Rules, timings *CardLoadTimings) (*engine.CardSet, CardsOrigin, func(), error) {
	if timings != nil {
		*timings = CardLoadTimings{}
	}
	dir, release, origin := r.Dir, func() {}, CardsOrigin{Dir: r.Dir}
	if dir == "" {
		started := time.Now()
		rs, err := fetchRuleset(ctx, r)
		if timings != nil {
			timings.Fetch = time.Since(started)
		}
		if err != nil {
			return nil, origin, nil, err
		}
		dir, release = rs.Dir, func() { _ = rs.Close() }
		origin = CardsOrigin{Name: rs.Name, Version: rs.Version, Source: rs.Source, FetchedAt: rs.FetchedAt}
	}
	origin.path = dir
	started := time.Now()
	set, err := loadCardDir(dir, r.Languages)
	if timings != nil {
		timings.Parse = time.Since(started)
	}
	if err != nil {
		release()
		return nil, origin, nil, err
	}
	return set, origin, release, nil
}

// loadCardDir loads the cards of dir; a directory with no valid card is an error.
func loadCardDir(dir string, languages []string) (*engine.CardSet, error) {
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory of vulnerability cards", ErrRulesUnavailable, dir)
	}
	if !hasCardFiles(dir) {
		return nil, fmt.Errorf("%w: no vulnerability cards in %s (no .cards files)", ErrRulesUnavailable, dir)
	}
	set, err := engine.LoadDirForLanguages(dir, languages)
	if err != nil {
		return nil, fmt.Errorf("%w: load cards from %s: %w", ErrRulesUnavailable, dir, err)
	}
	if len(set.Cards) == 0 {
		msg := "no vulnerability cards"
		if len(set.Invalid) > 0 {
			msg = fmt.Sprintf("no valid vulnerability cards (%d invalid, first: %v)", len(set.Invalid), set.Invalid[0])
		}
		return nil, fmt.Errorf("%w: %s in %s", ErrRulesUnavailable, msg, dir)
	}
	return set, nil
}

// hasCardFiles reports whether dir holds a .cards file at any depth.
func hasCardFiles(dir string) bool {
	found := false
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".cards") {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found
}

func fetchRuleset(ctx context.Context, r Rules) (*rulesets.Ruleset, error) {
	if r.API.APIKey == "" {
		return nil, fmt.Errorf("%w: API key required for the vulnerability rules: set --api-key or SCANOSS_API_KEY, or use --rules-dir", ErrRulesUnavailable)
	}
	ref := r.Ruleset
	if ref == "" {
		ref = DefaultRuleset
	}
	name, version, err := rulesets.ParseRef(ref)
	if err != nil {
		return nil, err
	}
	hc, err := scanoss.NewHTTPClient(r.API)
	if err != nil {
		return nil, err
	}
	client, err := rulesets.New(rulesets.Options{Domain: RulesDomain, APIURL: r.API.APIURL, APIKey: r.API.APIKey,
		HTTPClient: hc, CacheDir: r.CacheDir, NoCache: r.NoCache, MaxStale: r.MaxStale, Strict: r.Strict,
		LatestTTL: CardsLatestTTL})
	if err != nil {
		return nil, err
	}
	rs, err := client.Fetch(ctx, name, version)
	if err != nil {
		return nil, err
	}
	slog.Info("vulnerability rules", "name", rs.Name, "version", rs.Version, "from", rs.Source)
	return rs, nil
}

// IsRulesUnavailable reports whether err leaves a run without cards.
func IsRulesUnavailable(err error) bool { return errors.Is(err, ErrRulesUnavailable) }
