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

package binaryscan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"unicode"

	"github.com/package-url/packageurl-go"
)

const cryptoEndpoint = "/v3/cryptography/reachability/component"

// CryptoReport records component-level traces, not calls observed in the executable.
// Results are shared across artifacts by the exact (purl, version) pair.
type CryptoReport struct {
	ApplicationReachability string         `json:"application_reachability"`
	SkippedDetections       int            `json:"skipped_detections"`
	Results                 []CryptoResult `json:"results"`
}

// CryptoResult keeps the validated service block intact, including indirect
// findings, dependency coordinates, entry points, chains and supporting calls.
type CryptoResult struct {
	PURL              string             `json:"purl"`
	Version           string             `json:"version"`
	State             string             `json:"state"`
	RulesVersion      string             `json:"rules_version,omitempty"`
	MissingComponents []MissingComponent `json:"missing_components,omitempty"`
	Component         json.RawMessage    `json:"component,omitempty"`
}

// MissingComponent is a hole in the mined dependency closure.
type MissingComponent struct {
	PURL    string `json:"purl"`
	Version string `json:"version"`
}

// Incomplete reports whether any attempted lookup failed or had graph holes.
// Ineligible detections were never attempted and are counted separately.
func (r *CryptoReport) Incomplete() bool {
	for _, result := range r.Results {
		if result.State != "ready" {
			return true
		}
	}
	return false
}

var numericWildcard = regexp.MustCompile(`^[vV]?([0-9]+|[xX])(\.([0-9]+|[xX])){0,2}$`)

func eligible(c Component) bool {
	v := c.Version
	if c.Confidence != "present" || v == "" || strings.ContainsAny(v, "<>^~,*|![]()=&") ||
		strings.IndexFunc(v, unicode.IsSpace) >= 0 || strings.IndexFunc(v, unicode.IsControl) >= 0 ||
		(strings.ContainsAny(v, "xX") && numericWildcard.MatchString(v)) {
		return false
	}
	p, err := packageurl.FromString(c.PURL)
	return err == nil && p.Version == "" && (len(c.Versions) == 0 || len(c.Versions) == 1 && c.Versions[0] == v)
}

// EnrichCrypto requests a trace once per confirmed release. Co-presence in
// a binary is not evidence that one library overrides another's dependencies.
// A failed lookup does not erase the other results. Cancellation aborts the scan.
func (c *Client) EnrichCrypto(ctx context.Context, report *Report) error {
	out := &CryptoReport{ApplicationReachability: "unknown", Results: []CryptoResult{}}
	seen := make(map[[2]string]bool)
	for _, a := range report.Artifacts {
		for _, component := range a.Components {
			if a.Truncated || !eligible(component) {
				out.SkippedDetections++
				continue
			}
			pin := [2]string{component.PURL, component.Version}
			if seen[pin] {
				continue
			}
			seen[pin] = true
			if err := ctx.Err(); err != nil {
				return err
			}
			result := CryptoResult{PURL: pin[0], Version: pin[1]}
			result.State = c.trace(ctx, &result)
			out.Results = append(out.Results, result)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	report.CryptoReachability = out
	return nil
}

func (c *Client) trace(ctx context.Context, result *CryptoResult) string {
	raw, err := json.Marshal(map[string]any{
		"purl": result.PURL, "requirement": result.Version, "include_call_chains": true,
		"include_crypto_entry_points": true, "include_supporting_calls": true, "max_chains_per_asset": 3,
	})
	if err != nil {
		return "request_failed"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+cryptoEndpoint, bytes.NewReader(raw))
	if err != nil {
		return "request_failed"
	}
	c.setHeaders(req)
	// Custom authentication headers must not follow redirects to a different host.
	hc := *c.http
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req) // #nosec G704 -- fixed path on the configured API
	if err != nil {
		return requestFailure(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusGatewayTimeout {
		return "deadline"
	}
	if resp.StatusCode != http.StatusOK {
		return "request_failed"
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return requestFailure(err)
	}
	if len(body) > maxResponseBytes {
		return "invalid_response"
	}
	return result.accept(body)
}

func requestFailure(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline"
	}
	return "request_failed"
}

func (r *CryptoResult) accept(body []byte) string {
	var res struct {
		Status struct {
			Status string `json:"status"`
		} `json:"status"`
		Code    string             `json:"info_code"`
		Message string             `json:"info_message"`
		Rules   string             `json:"rules_version"`
		Missing []MissingComponent `json:"missing_components"`
		Data    []json.RawMessage  `json:"data"`
	}
	if json.Unmarshal(body, &res) != nil || res.Status.Status != "SUCCESS" || res.Code == "" {
		return "invalid_response"
	}
	if res.Code != "READY" {
		msg := strings.ToLower(res.Message)
		if strings.Contains(msg, "timeout") || strings.Contains(msg, "timed out") || strings.Contains(msg, "deadline") {
			return "deadline"
		}
		return "no_info"
	}
	if len(res.Data) != 1 {
		return "invalid_response"
	}
	var b struct {
		PURL        string `json:"purl"`
		Version     string `json:"version"`
		Requirement string `json:"requirement"`
		Actual      string `json:"actual_mined_version"`
		Fallback    bool   `json:"fallback"`
		Resolved    string `json:"resolved_version"`
		Method      string `json:"method"`
		Code        string `json:"info_code"`
		Count       *int   `json:"finding_count"`
		Findings    []struct {
			Assets []struct {
				ID string `json:"finding_id"`
			} `json:"cryptographic_assets"`
		} `json:"findings"`
	}
	if json.Unmarshal(res.Data[0], &b) != nil || b.PURL != r.PURL || (b.Code != "" && b.Code != "READY") {
		return "invalid_response"
	}
	if b.Actual != "" || b.Fallback || (b.Method != "" && b.Method != "exact") {
		return "fallback"
	}
	if b.Version != r.Version || (b.Requirement != "" && b.Requirement != r.Version) || (b.Resolved != "" && b.Resolved != r.Version) {
		return "version_mismatch"
	}
	// One findings entry groups all the assets for a file. An empty array
	// is a valid zero; absent fields or an inconsistent count are not.
	count := 0
	for _, file := range b.Findings {
		if len(file.Assets) == 0 {
			return "invalid_response"
		}
		for _, asset := range file.Assets {
			if asset.ID == "" {
				return "invalid_response"
			}
			count++
		}
	}
	if b.Findings == nil || b.Count == nil || *b.Count != count {
		return "invalid_response"
	}
	for _, m := range res.Missing {
		if m.PURL == "" {
			return "invalid_response"
		}
	}
	r.RulesVersion, r.MissingComponents, r.Component = res.Rules, res.Missing, res.Data[0]
	if len(res.Missing) > 0 {
		return "partial"
	}
	return "ready"
}
