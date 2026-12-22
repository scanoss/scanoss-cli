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

package scanoss

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	scanossapi "github.com/scanoss/scanoss.api-sdk"
)

// deobfuscatePaths swaps each result path from its opaque id to the real path, leaves an id the
// map does not cover untouched, and never touches a match's OssFilePath (the server's own path).
func TestDeobfuscatePaths(t *testing.T) {
	oss := "vendor/openssl/crypto/aes.c"
	result := &scanossapi.ScanResult{
		Files: []scanossapi.FileResult{
			{Path: "0.c", Matches: []scanossapi.MatchResult{{OssFilePath: oss}}},
			{Path: "1.h"},
			{Path: "7.c"}, // not in the map — a stale/partial map must not drop or corrupt it
		},
	}
	deobfuscatePaths(result, map[string]string{
		"0.c": "clientname/secret_module.c",
		"1.h": "clientname/include/secret.h",
	})

	want := []string{"clientname/secret_module.c", "clientname/include/secret.h", "7.c"}
	for i, w := range want {
		if result.Files[i].Path != w {
			t.Errorf("Files[%d].Path = %q; want %q", i, result.Files[i].Path, w)
		}
	}
	// The OSS file path is the server's, never obfuscated — it must be left exactly as received.
	if got := result.Files[0].Matches[0].OssFilePath; got != oss {
		t.Errorf("OssFilePath changed to %q; want %q", got, oss)
	}
}

// A nil result and an empty/nil map are the common "not obfuscated" case: both must be no-ops
// rather than panics.
func TestDeobfuscatePathsNoop(t *testing.T) {
	deobfuscatePaths(nil, map[string]string{"0.c": "a.c"}) // nil result
	r := &scanossapi.ScanResult{Files: []scanossapi.FileResult{{Path: "0.c"}}}
	deobfuscatePaths(r, nil)
	if r.Files[0].Path != "0.c" {
		t.Errorf("nil map changed the path to %q", r.Files[0].Path)
	}
}

// WithPathDeobfuscation restores real paths before the envelope is returned, so a caller (and
// the BOM rules that run on the way out) sees real paths from an obfuscated scan.
func TestWithPathDeobfuscationEndToEnd(t *testing.T) {
	result := json.RawMessage(`{
      "files": [{"path":"0.c","file_hash":"m","match_type":"file","matches":[{"url_hash":"h1"}]}],
      "components": {"h1": {"purls":["pkg:x/y"]}}
    }`)
	mock := &scanMock{completeAt: 1, result: result}
	c := newTestClient(t, mock.handler())

	env, err := c.Scan.WFP(context.Background(), []byte("file=aa,0,0.c\n"),
		WithPollInterval(time.Millisecond),
		WithPathDeobfuscation(map[string]string{"0.c": "clientname/secret.c"}))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if env.Result == nil || len(env.Result.Files) != 1 {
		t.Fatalf("unexpected result: %+v", env.Result)
	}
	if got := env.Result.Files[0].Path; got != "clientname/secret.c" {
		t.Errorf("result path = %q; want the de-obfuscated path", got)
	}
}
