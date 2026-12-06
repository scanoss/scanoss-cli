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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	engine "github.com/scanoss/reach/vulnreach"

	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

const (
	// ReachabilityEndpoint is the API path the application reachability request goes to.
	ReachabilityEndpoint = "/v3/vulnerabilities/reachability/application"
	// maxResponseBytes bounds one answer: every advisory of every dependency, with chains.
	maxResponseBytes = 512 << 20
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
	return &Client{baseURL: base, apiKey: cfg.APIKey, http: hc}, nil
}

// Reachability posts req and returns the server's response. A status other than 200 is a
// *StatusError; the outcome of a 200 is in the response's InfoCode.
func (c *Client) Reachability(ctx context.Context, req *engine.Request) (*engine.Response, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode the reachability request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+ReachabilityEndpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("create the reachability request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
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
