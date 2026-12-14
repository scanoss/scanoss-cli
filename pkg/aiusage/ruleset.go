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
	"fmt"
	"log/slog"

	scanossapi "github.com/scanoss/scanoss.api-sdk"

	"github.com/scanoss/scanoss.go/pkg/rulesets"
	"github.com/scanoss/scanoss.go/pkg/sbom"
	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

// DefaultRuleset is the ruleset Scan downloads when Options.Ruleset is empty.
const DefaultRuleset = "ai@latest"

// rulesDomain is the API path segment AI rulesets are served under.
const rulesDomain = "ai"

var (
	// ErrRulesUnavailable is matched by every error that leaves a scan without rules.
	ErrRulesUnavailable = rulesets.ErrUnavailable
	// ErrAPIKeyRequired is a scan with neither a rules directory nor an API key to lease rules with.
	ErrAPIKeyRequired = fmt.Errorf("%w: API key required", ErrRulesUnavailable)
	// ErrVerdictsUnavailable is a scan whose MCP servers could not be checked with the API key it
	// has: their verdicts are unknown, so the scan has no result.
	ErrVerdictsUnavailable = errors.New("MCP server verdicts unavailable")
)

// ruleSource is the directory a scan matches cards from and the ruleset it reports.
type ruleSource struct {
	dir   string
	info  sbom.AIRuleset
	close func()
}

// loadRules returns Options.RulesDir as given, else the ruleset the API serves for the key,
// downloaded or read from the cache and unpacked into a private directory close removes.
func loadRules(ctx context.Context, opts Options) (*ruleSource, error) {
	if opts.RulesDir != "" {
		return &ruleSource{dir: opts.RulesDir, info: localRuleset(opts.RulesDir), close: func() {}}, nil
	}
	if opts.API.APIKey == "" {
		return nil, ErrAPIKeyRequired
	}
	ref := opts.Ruleset
	if ref == "" {
		ref = DefaultRuleset
	}
	name, version, err := rulesets.ParseRef(ref)
	if err != nil {
		return nil, err
	}
	hc, err := scanoss.NewHTTPClient(opts.API)
	if err != nil {
		return nil, err
	}
	// The API picks the newest ruleset this version can read from the scanoss.go/<version> token.
	client, err := rulesets.New(rulesets.Options{Domain: rulesDomain, APIURL: opts.API.APIURL, APIKey: opts.API.APIKey,
		HTTPClient: hc, UserAgent: scanoss.UserAgent(opts.API.UserAgent), CacheDir: opts.CacheDir, NoCache: opts.NoCache, MaxStale: opts.MaxStale, Strict: opts.Strict})
	if err != nil {
		return nil, err
	}
	rs, err := client.Fetch(ctx, name, version)
	if err != nil {
		return nil, err
	}
	slog.Info("AI rules", "name", rs.Name, "version", rs.Version, "from", rs.Source)
	return &ruleSource{dir: rs.Dir, info: remoteRuleset(rs), close: func() { _ = rs.Close() }}, nil
}

// remoteRuleset reports a ruleset the API served. Whether it came from the cache is left to the
// log, so two identical runs give identical output.
func remoteRuleset(rs *rulesets.Ruleset) sbom.AIRuleset {
	return sbom.AIRuleset{
		Source:         sbom.AIRulesRemote,
		Name:           rs.Name,
		Version:        rs.Version,
		ChecksumSHA256: rs.Lease.PayloadSHA256,
		Lease:          &sbom.AIRulesetLease{ExpiresAt: rs.Lease.ExpiresAt, SigningKeyID: rs.Lease.SigningKeyID},
	}
}

// vulnerabilities returns the client MCP verdicts are looked up with, or nil without an API key:
// then nothing is asked and every verdict stays unknown. A client that cannot be built fails every
// lookup with the reason.
func vulnerabilities(opts Options) scanoss.VulnerabilityAPI {
	if opts.Vulnerabilities != nil {
		return opts.Vulnerabilities
	}
	if opts.API.APIKey == "" {
		return nil
	}
	client, err := scanoss.New(opts.API)
	if err != nil {
		return unavailableVulnerabilities{err: err}
	}
	return client.Vulnerabilities
}

type unavailableVulnerabilities struct {
	scanoss.VulnerabilityAPI
	err error
}

func (u unavailableVulnerabilities) Components(context.Context, []scanoss.Component, ...scanoss.DecorateOption) (*scanossapi.VulnerabilitiesResponse, error) {
	return nil, u.err
}
