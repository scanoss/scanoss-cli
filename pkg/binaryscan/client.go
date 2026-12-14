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
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/google/uuid"
	"github.com/scanoss/binscan/codesig"
	"github.com/scanoss/binscan/features"
	"github.com/scanoss/binscan/literals"

	"github.com/scanoss/scanoss.go/pkg/scanoss"
)

const (
	// Endpoint is the API path artifacts are identified at.
	Endpoint = "/v3/binaries/identify"
	// CodesigVersion and BinsigVersion are the hash versions this client produces and sends.
	// The API rejects a request whose version it does not serve.
	CodesigVersion = codesig.Version
	BinsigVersion  = literals.Version

	// DefaultBatchSize is the most artifacts in one request.
	DefaultBatchSize = 20
	// MaxHashesPerRequest bounds the hashes of one request. An artifact larger than this is
	// sent alone, whole.
	MaxHashesPerRequest = 400_000

	maxResponseBytes = 256 << 20
	maxErrorBytes    = 64 << 10
)

// ErrAPIKeyRequired is a run against the default endpoint without an API key.
var ErrAPIKeyRequired = errors.New("API key required: set --api-key or SCANOSS_API_KEY")

// StatusError is a response other than 200.
type StatusError struct {
	StatusCode int
	Body       string
}

func (e *StatusError) Error() string {
	msg := fmt.Sprintf("the SCANOSS API answered %d to the binary identification request", e.StatusCode)
	switch e.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		msg += " (check the API key)"
	case http.StatusNotFound:
		msg += " (this API does not serve binary identification)"
	}
	if e.Body != "" {
		msg += ": " + e.Body
	}
	return msg
}

// RequestArtifact is one artifact of a request: an opaque ID, hashes and candidate version tokens.
type RequestArtifact struct {
	ID      string   `json:"id"`
	Codesig []string `json:"codesig"`
	Strings []string `json:"strings"`
	Tables  []string `json:"tables"`
	// VersionStrings is omitted when empty.
	VersionStrings []VersionString `json:"version_strings,omitempty"`
}

// Request is the body of POST /v3/binaries/identify.
type Request struct {
	CodesigVersion string            `json:"codesig_version"`
	BinsigVersion  string            `json:"binsig_version"`
	Artifacts      []RequestArtifact `json:"artifacts"`

	// Batches records the input index for each ID. Never part of the JSON body.
	inputIndex map[string]int
}

// Evidence is why the API reports a component.
type Evidence struct {
	CodesigSpecific int     `json:"codesig_specific"`
	StringsSpecific int     `json:"strings_specific"`
	Tables          int     `json:"tables"`
	Score           float64 `json:"score"`
	TableWindows    int     `json:"table_windows"`
	VersionStrings  int     `json:"version_strings"`
	VersionFrom     string  `json:"version_from,omitempty"`
}

// Component is a component the API identified in an artifact. Versions holds one release when
// the evidence separates it, the honest range when it does not, and is empty when unknown.
type Component struct {
	PURL       string   `json:"purl"`
	Version    string   `json:"version,omitempty"`
	Versions   []string `json:"versions,omitempty"`
	Evidence   Evidence `json:"evidence"`
	Confidence string   `json:"confidence,omitempty"`
}

// KB names the data generation that answered.
type KB struct {
	CodesigVersion string `json:"codesig_version,omitempty"`
	BinsigVersion  string `json:"binsig_version,omitempty"`
	Tables         string `json:"tables,omitempty"`
}

// ResponseArtifact is the answer for one artifact.
type ResponseArtifact struct {
	ID         string      `json:"id"`
	Components []Component `json:"components"`
}

// Response is the body the API answers.
type Response struct {
	Artifacts []ResponseArtifact `json:"artifacts"`
	KB        *KB                `json:"kb,omitempty"`
}

// Client sends identification requests to the SCANOSS API.
type Client struct {
	baseURL, apiKey string
	http            *http.Client
}

// NewClient returns the client for the API cfg names, with its proxy, CA and TLS settings. The
// default endpoint needs an API key; a custom one (on-premise) may run keyless.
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

func (c *Client) setHeaders(httpReq *http.Request) {
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", scanoss.UserAgent(""))
	if c.apiKey != "" {
		httpReq.Header.Set("x-api-key", c.apiKey)
		httpReq.Header.Set("x-Session", c.apiKey)
	}
}

// Identify posts req and returns the answer. A status other than 200 is a *StatusError.
func (c *Client) Identify(ctx context.Context, req *Request) (*Response, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("binaryscan: encode the request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+Endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("binaryscan: create the request: %w", err)
	}
	c.setHeaders(httpReq)
	resp, err := c.http.Do(httpReq) // #nosec G704 -- the configured API URL plus a fixed endpoint
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("binaryscan: identification request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBytes))
		return nil, &StatusError{StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(body))}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("binaryscan: read the response: %w", err)
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("binaryscan: the response is larger than %d bytes", maxResponseBytes)
	}
	var out Response
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("binaryscan: decode the response: %w", err)
	}
	return &out, nil
}

// Batches splits the artifacts that carry hashes into requests of at most batchSize artifacts
// and MaxHashesPerRequest hashes (an artifact over the cap goes alone). Artifacts without
// hashes are not sent. Each artifact gets a fresh ID unrelated to its local path.
func Batches(artifacts []*Artifact, batchSize int) []*Request {
	if batchSize <= 0 {
		batchSize = DefaultBatchSize
	}
	var out []*Request
	var cur *Request
	hashes := 0
	for i, a := range artifacts {
		n := a.hashCount()
		if n == 0 {
			continue
		}
		if cur != nil && (len(cur.Artifacts) >= batchSize || hashes+n > MaxHashesPerRequest) {
			out, cur, hashes = append(out, cur), nil, 0
		}
		if cur == nil {
			cur = &Request{CodesigVersion: CodesigVersion, BinsigVersion: BinsigVersion, inputIndex: make(map[string]int)}
		}
		id := uuid.NewString()
		cur.inputIndex[id] = i
		cur.Artifacts = append(cur.Artifacts, RequestArtifact{ID: id, Codesig: nonNil(a.Codesig), Strings: nonNil(a.Strings), Tables: nonNil(a.Tables), VersionStrings: a.VersionStrings})
		hashes += n
	}
	if cur != nil {
		out = append(out, cur)
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ArtifactResult is the outcome for one artifact: what the API identified and what the binary
// states about itself.
type ArtifactResult struct {
	Path       string           `json:"path"`
	Components []Component      `json:"components"`
	Metadata   []features.Claim `json:"metadata,omitempty"`
	// Truncated is set when the file had more hashes than the API takes and was sent cut.
	Truncated bool `json:"truncated,omitempty"`
}

// Report is the result of a scan.
type Report struct {
	Format         string           `json:"format"`
	CodesigVersion string           `json:"codesig_version"`
	BinsigVersion  string           `json:"binsig_version"`
	KB             *KB              `json:"kb,omitempty"`
	Artifacts      []ArtifactResult `json:"artifacts"`
	// Skipped counts the files that were not ELF, PE or Mach-O or could not be read.
	Skipped            int           `json:"skipped_files"`
	CryptoReachability *CryptoReport `json:"crypto_reachability,omitempty"`
}

// ReportFormat identifies the JSON document.
const ReportFormat = "scanoss-binary-scan/1"

// defaultIdentifyConcurrency bounds concurrent POST /v3/binaries/identify batches.
const defaultIdentifyConcurrency = 4

// Identify sends the artifacts in batches (up to defaultIdentifyConcurrency in flight) and
// merges the answers with the local metadata, one result per artifact in the order given.
// The API must echo each sent ID once, even for no match.
func Identify(ctx context.Context, c *Client, col *Collection, batchSize int) (*Report, error) {
	report := &Report{Format: ReportFormat, CodesigVersion: CodesigVersion, BinsigVersion: BinsigVersion, Skipped: col.Skipped}
	for _, a := range col.Artifacts {
		report.Artifacts = append(report.Artifacts, ArtifactResult{Path: a.ID, Components: []Component{}, Metadata: a.Metadata, Truncated: a.Truncated})
	}
	batches := Batches(col.Artifacts, batchSize)
	if len(batches) == 0 {
		return report, nil
	}
	resps := make([]*Response, len(batches))
	bctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu       sync.Mutex
		firstErr error
		wg       sync.WaitGroup
	)
	sem := make(chan struct{}, min(defaultIdentifyConcurrency, len(batches)))
	for idx, req := range batches {
		sem <- struct{}{}
		wg.Add(1)
		go func(i int, r *Request) {
			defer func() {
				<-sem
				wg.Done()
			}()
			if bctx.Err() != nil {
				return
			}
			resp, err := c.Identify(bctx, r)
			if err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
					cancel()
				}
				mu.Unlock()
				return
			}
			resps[i] = resp
		}(idx, req)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for idx, req := range batches {
		resp := resps[idx]
		if resp == nil {
			return nil, errors.New("binaryscan: missing identification response")
		}
		if resp.KB != nil {
			report.KB = resp.KB
		}
		for _, ra := range resp.Artifacts {
			i, ok := req.inputIndex[ra.ID]
			if !ok {
				return nil, errors.New("binaryscan: unknown or duplicate artifact ID in identification response")
			}
			delete(req.inputIndex, ra.ID)
			if len(ra.Components) > 0 {
				report.Artifacts[i].Components = ra.Components
			}
		}
		if len(req.inputIndex) != 0 {
			return nil, fmt.Errorf("binaryscan: identification response missing %d artifacts", len(req.inputIndex))
		}
	}
	return report, nil
}
