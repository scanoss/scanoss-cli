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
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/scanoss/reach/appreach"
	engine "github.com/scanoss/reach/vulnreach"

	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

const (
	// ReachabilityEndpoint is the API path the application reachability request goes to.
	ReachabilityEndpoint = "/v3/vulnerabilities/reachability/application"
	// maxResponseBytes bounds one answer: every advisory of every dependency, with chains.
	maxResponseBytes = 512 << 20
	// maxPlainRequestBytes is the largest request sent uncompressed. A larger one goes as gzip,
	// to stay below the request size limit of a gateway in front of the API.
	maxPlainRequestBytes = 8 << 20
	// maxErrorBytes bounds the body read to describe a failed status.
	maxErrorBytes = 64 << 10
)

// ErrAPIKeyRequired is an online run against the default endpoint without an API key.
var ErrAPIKeyRequired = errors.New("API key required for the online mode: set --api-key or SCANOSS_API_KEY, or use --offline")

// StatusError is a response other than 200.
type StatusError struct {
	StatusCode int
	Body       string
}

func (e *StatusError) Error() string {
	msg := fmt.Sprintf("the SCANOSS API answered %d to the vulnerability reachability request", e.StatusCode)
	switch e.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		msg += " (check the API key)"
	case http.StatusNotFound:
		msg += " (this API does not serve the endpoint; use --offline)"
	}
	if e.Body != "" {
		msg += ": " + e.Body
	}
	return msg
}

// Client sends the application reachability request to the SCANOSS API.
type Client struct {
	baseURL, apiKey string
	http            *http.Client
	// vulnerabilities is the SDK's vulnerability service, for the advisories the API lists.
	vulnerabilities scanoss.VulnerabilityAPI
	// maxPlainBytes is maxPlainRequestBytes; tests lower it.
	maxPlainBytes int
}

// NewClient returns the client for the API cfg names, with its proxy, CA and TLS settings.
// The default endpoint needs an API key; a custom one (on-premise) may run keyless.
func NewClient(cfg scanoss.Config) (*Client, error) {
	base := strings.TrimRight(cfg.APIURL, "/")
	if base == "" {
		base = scanoss.DefaultAPIURL
	}
	if cfg.APIKey == "" && base == scanoss.DefaultAPIURL {
		return nil, ErrAPIKeyRequired
	}
	hc, err := scanoss.NewHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	sdk, err := scanoss.New(cfg)
	if err != nil {
		return nil, err
	}
	return &Client{baseURL: base, apiKey: cfg.APIKey, http: hc, vulnerabilities: sdk.Vulnerabilities, maxPlainBytes: maxPlainRequestBytes}, nil
}

// KnownAdvisories asks the API's vulnerability service which advisories it lists for the pinned
// version of each dependency, and returns their ids keyed by "purl@version", sorted, without
// repeats. A dependency with none has no key. The id is the advisory's own (a GHSA id, say), or
// its CVE when it has no other.
func (c *Client) KnownAdvisories(ctx context.Context, deps []appreach.Dependency) (map[string][]string, error) {
	comps := make([]scanoss.Component, 0, len(deps))
	for _, d := range deps {
		comps = append(comps, scanoss.Component{Purl: d.Purl, Requirement: d.Version})
	}
	resp, err := c.vulnerabilities.Components(ctx, comps)
	if err != nil {
		return nil, fmt.Errorf("vulnerability lookup: %w", err)
	}
	// Each answer is matched back to the pinned dependency it was asked for, by purl and version.
	pinned := map[string]bool{}
	for _, d := range deps {
		pinned[d.Purl+"@"+d.Version] = true
	}
	ids := map[string]map[string]bool{}
	for _, comp := range resp.Components {
		if comp.Purl == nil || comp.Vulnerabilities == nil {
			continue
		}
		key := *comp.Purl + "@" + cmp.Or(deref(comp.Requirement), deref(comp.Version))
		if !pinned[key] {
			continue
		}
		for _, v := range *comp.Vulnerabilities {
			if id := cmp.Or(deref(v.Id), deref(v.Cve)); id != "" {
				if ids[key] == nil {
					ids[key] = map[string]bool{}
				}
				ids[key][id] = true
			}
		}
	}
	known := make(map[string][]string, len(ids))
	for key, set := range ids {
		known[key] = slices.Sorted(maps.Keys(set))
	}
	return known, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Reachability posts req and returns the server's response. A status other than 200 is a
// *StatusError; the outcome of a 200 is in the response's InfoCode. A request over maxPlainBytes
// is sent as gzip, and once more uncompressed to a server that does not take gzip.
func (c *Client) Reachability(ctx context.Context, req *engine.Request) (*engine.Response, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode the reachability request: %w", err)
	}
	if len(payload) <= c.maxPlainBytes {
		return c.postReachability(ctx, payload, "")
	}
	packed, err := gzipBytes(payload)
	if err != nil {
		return nil, fmt.Errorf("compress the reachability request: %w", err)
	}
	resp, err := c.postReachability(ctx, packed, "gzip")
	// A server that does not take gzip answers 415, or 400 when it reads the body as JSON.
	var status *StatusError
	if errors.As(err, &status) && (status.StatusCode == http.StatusUnsupportedMediaType || status.StatusCode == http.StatusBadRequest) {
		slog.Debug("the API does not take a gzip reachability request; sending it uncompressed", "status", status.StatusCode)
		return c.postReachability(ctx, payload, "")
	}
	return resp, err
}

// gzipBytes compresses body at the fastest level: a call graph shrinks about ten times with it,
// and little more with a slower one.
func gzipBytes(body []byte) ([]byte, error) {
	var out bytes.Buffer
	zw, err := gzip.NewWriterLevel(&out, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(body); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// postReachability posts one encoded request and decodes the answer.
func (c *Client) postReachability(ctx context.Context, payload []byte, encoding string) (*engine.Response, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+ReachabilityEndpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("create the reachability request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if encoding != "" {
		httpReq.Header.Set("Content-Encoding", encoding)
	}
	httpReq.Header.Set("User-Agent", scanoss.UserAgent(""))
	if c.apiKey != "" {
		httpReq.Header.Set("x-api-key", c.apiKey)
		httpReq.Header.Set("x-Session", c.apiKey)
	}
	resp, err := c.http.Do(httpReq) // #nosec G704 -- the configured API URL plus a fixed endpoint
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("vulnerability reachability request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBytes))
		return nil, &StatusError{StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(body))}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read the reachability response: %w", err)
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("the reachability response is larger than %d bytes", maxResponseBytes)
	}
	var out engine.Response
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode the reachability response: %w", err)
	}
	return &out, nil
}
