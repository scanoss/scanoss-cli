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
	"archive/tar"
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/scanoss/scanoss.go/pkg/binaryscan"
)

// binary scan walks a directory, skips what is not ELF, sends the hashes of the rest to the
// identification endpoint and writes the merged result in the format asked for.
func TestBinaryScanCommand(t *testing.T) {
	tiny, err := os.ReadFile(filepath.Join("..", "pkg", "binaryscan", "testdata", "tiny"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"bin/tiny": tiny, "notes.txt": []byte("not a binary\n")} {
		if err := os.WriteFile(filepath.Join(root, name), data, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	var requests int
	var key string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		key = r.Header.Get("x-api-key")
		if r.URL.Path != binaryscan.Endpoint {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req binaryscan.Request
		if err := json.Unmarshal(body, &req); err != nil || len(req.Artifacts) != 1 || req.Artifacts[0].ID == "" || bytes.Contains(body, []byte("tiny")) {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, `{"artifacts":[{"id":%q,"components":[{"purl":"pkg:github/acme/lib","version":"1.2.3","versions":["1.2.3"],"evidence":{"codesig_specific":5,"strings_specific":1,"tables":0,"score":9,"version_from":"code","table_windows":4,"version_strings":1},"confidence":"present"}]}],"kb":{"tables":"gen-1"}}`, req.Artifacts[0].ID)
	}))
	defer srv.Close()

	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
	run := func(format string) string {
		t.Helper()
		out := filepath.Join(t.TempDir(), "out")
		rootCmd.SetArgs([]string{"binary", "scan", root, "--api-url", srv.URL, "--api-key", "test-key", "--format", format, "--batch-size", "5", "--output", out})
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("binary scan --format %s: %v", format, err)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	var report binaryscan.Report
	if err := json.Unmarshal([]byte(run("json")), &report); err != nil {
		t.Fatal(err)
	}
	if key != "test-key" || requests != 1 || report.CryptoReachability != nil || report.Skipped != 1 || len(report.Artifacts) != 1 ||
		report.Artifacts[0].Path != "bin/tiny" || len(report.Artifacts[0].Components) != 1 ||
		report.Artifacts[0].Components[0].PURL != "pkg:github/acme/lib" ||
		report.Artifacts[0].Components[0].Evidence.VersionFrom != "code" ||
		report.Artifacts[0].Components[0].Evidence.TableWindows != 4 ||
		report.Artifacts[0].Components[0].Evidence.VersionStrings != 1 {
		t.Fatalf("key=%q requests=%d report=%+v", key, requests, report)
	}
	cdx := run("cyclonedx")
	if !strings.Contains(cdx, `"purl": "pkg:github/acme/lib@1.2.3"`) || !strings.Contains(cdx, `"location": "bin/tiny"`) {
		t.Fatalf("CycloneDX output: %s", cdx)
	}

	rootCmd.SetArgs([]string{"binary", "scan", root, "--api-url", srv.URL, "--api-key", "k", "--format", "spdx"})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("--format spdx accepted")
	}
	rootCmd.SetArgs([]string{"binary", "scan", filepath.Join(root, "missing"), "--api-url", srv.URL, "--api-key", "k", "--format", "json"})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("a missing input accepted")
	}
}

// binary scan pulls an image reference that is not a local path from its registry, scans its
// final filesystem, and sends the API key to the API only, never to the registry.
func TestBinaryScanImageReference(t *testing.T) {
	tiny, err := os.ReadFile(filepath.Join("..", "pkg", "binaryscan", "testdata", "tiny"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	var (
		regMu        sync.Mutex
		registryKeys []string
	)
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		regMu.Lock()
		registryKeys = append(registryKeys, r.Header.Get("x-api-key")+r.Header.Get("x-session")+r.Header.Get("Authorization"))
		regMu.Unlock()
		registryHandler.ServeHTTP(w, r)
	}))
	defer reg.Close()
	host := strings.TrimPrefix(reg.URL, "http://")
	pushTestImage(t, host+"/app:1", map[string][]byte{"usr/bin/tiny": tiny})

	var artifacts []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req binaryscan.Request
		_ = json.NewDecoder(r.Body).Decode(&req)
		for _, a := range req.Artifacts {
			artifacts = append(artifacts, a.ID)
		}
		echoNoMatches(w, req)
	}))
	defer api.Close()

	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
	t.Cleanup(func() { _ = binaryScanCmd.Flags().Set("platform", "linux/amd64") })

	out := filepath.Join(t.TempDir(), "out")
	rootCmd.SetArgs([]string{"binary", "scan", host + "/app:1", "--api-url", api.URL, "--api-key", "test-key", "--format", "cyclonedx", "--output", out})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("binary scan of an image reference: %v", err)
	}
	if len(artifacts) != 1 || artifacts[0] == "" || strings.Contains(artifacts[0], "tiny") {
		t.Fatalf("artifacts sent = %v, want one opaque ID", artifacts)
	}
	for _, k := range registryKeys {
		if k != "" {
			t.Fatalf("the registry received a credential header: %q", k)
		}
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"name": "app:1"`) {
		t.Fatalf("the BOM does not name the image: %s", data)
	}

	rootCmd.SetArgs([]string{"binary", "scan", host + "/app:1", "--api-url", api.URL, "--api-key", "k", "--platform", "linux"})
	if err := rootCmd.Execute(); err == nil || !strings.Contains(err.Error(), "--platform") {
		t.Fatalf("--platform linux: %v, want a usage error", err)
	}
}

// registryHandler is an in-process registry shared by the tests of this package.
var registryHandler = registry.New(registry.Logger(log.New(io.Discard, "", 0)))

// pushTestImage pushes a one-layer linux/amd64 image holding the files to ref.
func pushTestImage(t *testing.T, ref string, files map[string][]byte, opts ...remote.Option) {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(data)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil })
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(empty.Image, l)
	if err != nil {
		t.Fatal(err)
	}
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(r, img, opts...); err != nil {
		t.Fatal(err)
	}
}

// --ignore-cert-errors is for the SCANOSS API: the registry's certificate is still verified,
// against the system pool plus --ca-cert.
func TestBinaryScanRegistryKeepsTLSVerification(t *testing.T) {
	tiny, err := os.ReadFile(filepath.Join("..", "pkg", "binaryscan", "testdata", "tiny"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	reg := httptest.NewTLSServer(registryHandler)
	defer reg.Close()
	ref := strings.TrimPrefix(reg.URL, "https://") + "/tls:1"
	pushTestImage(t, ref, map[string][]byte{"bin/tiny": tiny}, remote.WithTransport(reg.Client().Transport))
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: reg.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(http.HandlerFunc(noMatchHandler))
	defer api.Close()

	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
	t.Cleanup(func() {
		_ = binaryCmd.PersistentFlags().Set("ignore-cert-errors", "false")
		_ = binaryCmd.PersistentFlags().Set("ca-cert", "")
	})
	out := filepath.Join(t.TempDir(), "out")

	rootCmd.SetArgs([]string{"binary", "scan", ref, "--api-url", api.URL, "--api-key", "k", "--ignore-cert-errors", "--output", out})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("--ignore-cert-errors skipped the registry's certificate verification")
	}
	rootCmd.SetArgs([]string{"binary", "scan", ref, "--api-url", api.URL, "--api-key", "k", "--ignore-cert-errors", "--ca-cert", ca, "--output", out})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("--ca-cert did not reach the registry transport: %v", err)
	}
}

// A local input never reads the CA file the registry transport would use: under
// --ignore-cert-errors a missing one keeps being ignored, as apiConfig promises.
func TestBinaryScanLocalInputDoesNotReadTheCA(t *testing.T) {
	tiny, err := os.ReadFile(filepath.Join("..", "pkg", "binaryscan", "testdata", "tiny"))
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "tiny")
	if err := os.WriteFile(bin, tiny, 0o755); err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(http.HandlerFunc(noMatchHandler))
	defer api.Close()

	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
	t.Cleanup(func() {
		_ = binaryCmd.PersistentFlags().Set("ignore-cert-errors", "false")
		_ = binaryCmd.PersistentFlags().Set("ca-cert", "")
	})
	missing := filepath.Join(t.TempDir(), "missing-ca.pem")
	rootCmd.SetArgs([]string{"binary", "scan", bin, "--api-url", api.URL, "--api-key", "k", "--ignore-cert-errors", "--ca-cert", missing, "--output", filepath.Join(t.TempDir(), "out")})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("a local scan read the CA file: %v", err)
	}
}

func noMatchHandler(w http.ResponseWriter, r *http.Request) {
	var req binaryscan.Request
	_ = json.NewDecoder(r.Body).Decode(&req)
	echoNoMatches(w, req)
}

func echoNoMatches(w http.ResponseWriter, req binaryscan.Request) {
	var resp binaryscan.Response
	for _, a := range req.Artifacts {
		resp.Artifacts = append(resp.Artifacts, binaryscan.ResponseArtifact{ID: a.ID})
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func TestBinaryCmdHiddenUntilGA(t *testing.T) {
	if !binaryCmd.Hidden {
		t.Fatalf("binaryCmd.Hidden = false, want true while binary scanning is experimental")
	}
}

func TestBinaryScanCryptoReachability(t *testing.T) {
	input := filepath.Join("..", "pkg", "binaryscan", "testdata", "tiny")
	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
	t.Cleanup(func() {
		_ = binaryScanCmd.Flags().Set("crypto-reachability", "false")
		_ = binaryScanCmd.Flags().Set("format", "json")
	})
	rootCmd.SetArgs([]string{"binary", "scan", "not-a-file", "--format", "cyclonedx", "--crypto-reachability", "--output", ""})
	if err := rootCmd.Execute(); err == nil || !strings.Contains(err.Error(), "--crypto-reachability requires --format json") {
		t.Fatalf("want format error before scanning; got %v", err)
	}

	const p = "pkg:github/example/lib"
	for _, tc := range []struct {
		name, confidence, state string
		partial                 bool
	}{
		{"indirect", "present", "ready", false},
		{"hole", "present", "partial", true},
		{"candidate", "candidate", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case binaryscan.Endpoint:
					var req binaryscan.Request
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Artifacts) != 1 {
						t.Error("unexpected identification payload")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					fmt.Fprintf(w, `{"artifacts":[{"id":%q,"components":[{"purl":%q,"version":"v1","confidence":%q}]}]}`, req.Artifacts[0].ID, p, tc.confidence)
				case "/v3/cryptography/reachability/component":
					if tc.state == "" {
						t.Error("candidate queried")
					}
					missing := ""
					if tc.partial {
						missing = `"missing_components":[{"purl":"pkg:github/example/hole","version":"2"}],`
					}
					fmt.Fprintf(w, `{"info_code":"READY","status":{"status":"SUCCESS"},%s"data":[
       {"purl":%q,"version":"v1","finding_count":1,"findings":[
         {"dependency_info":{"purl":"pkg:github/example/leaf","version":"3"},
          "cryptographic_assets":[{"finding_id":"f","source":"indirect","reachability":"unreachable",
          "call_chains":[{"path":["leaf"]}]}]}]}]}`, missing, p)
				default:
					t.Errorf("unexpected path: %s", r.URL.Path)
				}
			}))
			defer srv.Close()
			out := filepath.Join(t.TempDir(), "results.json")
			rootCmd.SetArgs([]string{"binary", "scan", input, "--format", "json", "--api-url", srv.URL, "--api-key", "test-key", "--crypto-reachability", "-o", out})
			var err error
			stderr := captureStderr(t, func() { err = rootCmd.Execute() })
			if tc.partial {
				if err == nil || !strings.Contains(err.Error(), "crypto reachability incomplete") {
					t.Fatalf("expected partial report error; got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			var report binaryscan.Report
			if err := json.Unmarshal(raw, &report); err != nil || len(report.Artifacts) != 1 || report.CryptoReachability == nil {
				t.Fatalf("bad report: %s", raw)
			}
			cr := report.CryptoReachability
			if tc.state == "" {
				if cr.SkippedDetections != 1 || len(cr.Results) != 0 || !strings.Contains(stderr, "No eligible crypto lookups") {
					t.Fatalf("missing skip signal: %+v %s", cr, stderr)
				}
				return
			}
			if cr.ApplicationReachability != "unknown" || len(cr.Results) != 1 || cr.Results[0].State != tc.state ||
				!bytes.Contains(cr.Results[0].Component, []byte("unreachable")) || !bytes.Contains(cr.Results[0].Component, []byte("pkg:github/example/leaf")) {
				t.Fatalf("lost component trace: %s", raw)
			}
		})
	}
}
