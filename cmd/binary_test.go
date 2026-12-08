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
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
		if err := json.Unmarshal(body, &req); err != nil || len(req.Artifacts) != 1 || req.Artifacts[0].ID != "bin/tiny" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"artifacts":[{"id":"bin/tiny","components":[{"purl":"pkg:github/acme/lib","version":"1.2.3","versions":["1.2.3"],"evidence":{"codesig_specific":5,"strings_specific":1,"tables":0,"score":9},"confidence":"present"}]}],"kb":{"tables":"gen-1"}}`))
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
	if key != "test-key" || requests != 1 || report.Skipped != 1 || len(report.Artifacts) != 1 ||
		report.Artifacts[0].Components[0].PURL != "pkg:github/acme/lib" {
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
