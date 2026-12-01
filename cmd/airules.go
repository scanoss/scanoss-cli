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

package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/scanoss/scanoss.go/pkg/aiusage"
	"github.com/scanoss/scanoss.go/pkg/rulesets"
	"github.com/scanoss/scanoss.go/pkg/sbom"
	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

// AI rulesets the API serves. Every one needs an API key: no AI rules are published.
const (
	aiRulesDomain      = "ai"
	aiRulesRef         = "ai@latest"
	aiRulesFlagHelp    = "AI ruleset to download, name@version (default: ai@latest; needs an API key)"
	noRemoteRulesUsage = "Do not download AI rules; needs --rules-dir"
)

// errAPIKeyRequired is the run without a key or local rules, as crypto-finder reports it.
var errAPIKeyRequired = errors.New("API key required for AI rules: set --api-key or SCANOSS_API_KEY, or use --rules-dir")

// addAIRulesFlags adds the flags that choose where AI rules come from.
func addAIRulesFlags(cmd *cobra.Command) {
	fs := cmd.Flags()
	fs.String("ruleset", "", aiRulesFlagHelp)
	fs.Bool("no-remote-rules", false, noRemoteRulesUsage)
	fs.Bool("no-cache", false, "Download the ruleset again and refresh the cache")
	fs.String("max-stale-age", "30d", "When the API is unreachable, use an expired cached ruleset up to this age (e.g. 30d, 2w, 720h; at most 90d). Does not apply while the API answers")
	fs.Bool("strict", false, "Fail when the API is unreachable instead of using an expired cached ruleset")
}

// parseAge reads a duration that may count days (30d) or weeks (2w), as crypto-finder's
// --max-stale-age does.
func parseAge(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	for suffix, unit := range map[string]time.Duration{"d": 24 * time.Hour, "w": 7 * 24 * time.Hour} {
		if n, ok := strings.CutSuffix(s, suffix); ok {
			v, err := strconv.Atoi(n)
			if err != nil || v < 0 {
				return 0, fmt.Errorf("invalid duration %q", s)
			}
			return time.Duration(v) * unit, nil
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

// aiRules are the rules a run matches: a local directory, or a downloaded ruleset unpacked into a
// private directory that close removes.
type aiRules struct {
	dir   string
	info  []sbom.AIRuleset
	close func()
}

// resolveAIRules returns the AI rules a command runs with: --rules-dir when given, else the
// ruleset the API serves for the key. Rules that cannot be had end the run with exit code 3.
func resolveAIRules(cmd *cobra.Command) (*aiRules, error) {
	if dir, _ := cmd.Flags().GetString("rules-dir"); dir != "" {
		return &aiRules{dir: dir, info: []sbom.AIRuleset{aiusage.LocalRuleset(dir)}, close: func() {}}, nil
	}
	if noRemote, _ := cmd.Flags().GetBool("no-remote-rules"); noRemote {
		return nil, &exitError{code: rulesets.ExitCode, err: errors.New("no AI rules: --no-remote-rules needs --rules-dir")}
	}
	cfg, err := apiConfig(cmd)
	if err != nil {
		return nil, err
	}
	if cfg.APIKey == "" {
		return nil, &exitError{code: rulesets.ExitCode, err: errAPIKeyRequired}
	}
	ref, _ := cmd.Flags().GetString("ruleset")
	if ref == "" {
		ref = aiRulesRef
	}
	name, version, err := rulesets.ParseRef(ref)
	if err != nil {
		return nil, err
	}
	hc, err := scanoss.NewHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	noCache, _ := cmd.Flags().GetBool("no-cache")
	strict, _ := cmd.Flags().GetBool("strict")
	ageFlag, _ := cmd.Flags().GetString("max-stale-age")
	maxStale, err := parseAge(ageFlag)
	if err != nil {
		return nil, fmt.Errorf("--max-stale-age: %w", err)
	}
	if maxStale > rulesets.MaxStaleLimit {
		return nil, fmt.Errorf("--max-stale-age %s: at most 90d", ageFlag)
	}
	client, err := rulesets.New(rulesets.Options{Domain: aiRulesDomain, APIURL: cfg.APIURL, APIKey: cfg.APIKey, HTTPClient: hc,
		NoCache: noCache, MaxStale: maxStale, Strict: strict})
	if err != nil {
		return nil, err
	}
	rs, err := client.Fetch(context.Background(), name, version)
	if err != nil {
		if errors.Is(err, rulesets.ErrUnavailable) {
			return nil, &exitError{code: rulesets.ExitCode, err: err}
		}
		return nil, err
	}
	slog.Info("AI rules", "name", rs.Name, "version", rs.Version, "from", rs.Source)
	return &aiRules{dir: rs.Dir, info: []sbom.AIRuleset{remoteRuleset(rs)}, close: func() { _ = rs.Close() }}, nil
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
