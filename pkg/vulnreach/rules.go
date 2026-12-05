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
const DefaultRuleset = "vulnerabilities@latest"

// RulesDomain is the API path segment vulnerability rulesets are served under.
const RulesDomain = "vulnerabilities"

// remoteRulesServed is false until the SCANOSS API serves the vulnerabilities domain. Until
// then a run needs a local rules directory, and --ruleset fails with ErrRemoteRulesNotServed.
const remoteRulesServed = false

var (
	// ErrRulesUnavailable is matched by every error that leaves a run without cards.
	ErrRulesUnavailable = rulesets.ErrUnavailable
	// ErrRemoteRulesNotServed is a request for a ruleset the API does not serve yet.
	ErrRemoteRulesNotServed = fmt.Errorf("%w: vulnerability rulesets are not served by the SCANOSS API yet; use --rules-dir with a local directory of vulnerability cards", ErrRulesUnavailable)
)

// Rules choose where the vulnerability cards come from.
type Rules struct {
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

// LoadCards returns the cards of Rules.Dir, or of the ruleset the API serves, and a function
// that releases what was downloaded. A directory that holds no valid card is an error: a run
// with nothing to match would read as clean.
func LoadCards(ctx context.Context, r Rules) (*engine.CardSet, func(), error) {
	dir, release := r.Dir, func() {}
	if dir == "" {
		if !remoteRulesServed {
			return nil, nil, ErrRemoteRulesNotServed
		}
		rs, err := fetchRuleset(ctx, r)
		if err != nil {
			return nil, nil, err
		}
		dir, release = rs.Dir, func() { _ = rs.Close() }
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		release()
		return nil, nil, fmt.Errorf("%w: %s is not a directory of vulnerability cards", ErrRulesUnavailable, dir)
	}
	if !hasCardFiles(dir) {
		release()
		return nil, nil, fmt.Errorf("%w: no vulnerability cards in %s (no .cards files)", ErrRulesUnavailable, dir)
	}
	set, err := engine.LoadDir(dir)
	if err != nil {
		release()
		return nil, nil, fmt.Errorf("%w: load cards from %s: %w", ErrRulesUnavailable, dir, err)
	}
	if len(set.Cards) == 0 {
		release()
		msg := "no vulnerability cards"
		if len(set.Invalid) > 0 {
			msg = fmt.Sprintf("no valid vulnerability cards (%d invalid, first: %v)", len(set.Invalid), set.Invalid[0])
		}
		return nil, nil, fmt.Errorf("%w: %s in %s", ErrRulesUnavailable, msg, dir)
	}
	return set, release, nil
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
		return nil, fmt.Errorf("%w: API key required", ErrRulesUnavailable)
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
		HTTPClient: hc, CacheDir: r.CacheDir, NoCache: r.NoCache, MaxStale: r.MaxStale, Strict: r.Strict})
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
