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
	"archive/zip"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scanoss/binscan/features"
)

func buildTestJar(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildTestAsar(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var payload bytes.Buffer
	root := map[string]any{"files": map[string]any{}}
	for p, body := range files {
		parts := strings.Split(p, "/")
		cur := root["files"].(map[string]any)
		for _, dir := range parts[:len(parts)-1] {
			next, ok := cur[dir].(map[string]any)
			if !ok {
				next = map[string]any{"files": map[string]any{}}
				cur[dir] = next
			}
			cur = next["files"].(map[string]any)
		}
		off := payload.Len()
		payload.Write(body)
		cur[parts[len(parts)-1]] = map[string]any{
			"size":   len(body),
			"offset": fmt.Sprintf("%d", off),
		}
	}
	hdrJSON, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	paddedLen := (len(hdrJSON) + 3) &^ 3
	hdrPadded := append(hdrJSON, bytes.Repeat([]byte{0}, paddedLen-len(hdrJSON))...)

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(hdrPadded)+8))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(hdrPadded)+4))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(hdrJSON)))
	out.Write(hdrPadded)
	out.Write(payload.Bytes())
	return out.Bytes()
}

func buildTestPyInstaller(t *testing.T, baseELF []byte, entries []struct {
	name string
	typ  byte
	data []byte
}) []byte {
	t.Helper()
	var pkg bytes.Buffer
	var toc bytes.Buffer
	for _, e := range entries {
		var compressed bytes.Buffer
		zw := zlib.NewWriter(&compressed)
		_, _ = zw.Write(e.data)
		_ = zw.Close()
		pos := pkg.Len()
		pkg.Write(compressed.Bytes())

		nameBytes := append([]byte(e.name), 0)
		for (18+len(nameBytes))%4 != 0 {
			nameBytes = append(nameBytes, 0)
		}
		_ = binary.Write(&toc, binary.BigEndian, uint32(18+len(nameBytes)))
		_ = binary.Write(&toc, binary.BigEndian, uint32(pos))
		_ = binary.Write(&toc, binary.BigEndian, uint32(compressed.Len()))
		_ = binary.Write(&toc, binary.BigEndian, uint32(len(e.data)))
		toc.WriteByte(1) // compressed
		toc.WriteByte(e.typ)
		toc.Write(nameBytes)
	}
	tocOff := pkg.Len()
	pkg.Write(toc.Bytes())
	pkgLen := pkg.Len() + pyiCookieSize21

	var cookie bytes.Buffer
	cookie.Write(pyiCookieMagic)
	_ = binary.Write(&cookie, binary.BigEndian, uint32(pkgLen))
	_ = binary.Write(&cookie, binary.BigEndian, uint32(tocOff))
	_ = binary.Write(&cookie, binary.BigEndian, uint32(toc.Len()))
	_ = binary.Write(&cookie, binary.BigEndian, uint32(312)) // Python 3.12
	var libName [64]byte
	copy(libName[:], "libpython3.12.so.1.0")
	cookie.Write(libName[:])

	out := append([]byte(nil), baseELF...)
	out = append(out, pkg.Bytes()...)
	out = append(out, cookie.Bytes()...)
	return out
}

func TestFingerprintRustCargoPaths(t *testing.T) {
	claims := rustMetadata([]string{
		"/home/u/.cargo/registry/src/index.crates.io-6f17d22bba15001f/aes-gcm-0.10.3/src/lib.rs",
		"/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/age-0.11.1/src/format.rs",
		"unrelated string",
	})
	if len(claims) != 2 {
		t.Fatalf("got %d claims (%+v), want 2", len(claims), claims)
	}
	if claims[0].PURL != "pkg:cargo/aes-gcm@0.10.3" || !claims[0].Exact || claims[0].Via != "cargo-registry-path" {
		t.Fatalf("claim[0] = %+v", claims[0])
	}
	if claims[1].PURL != "pkg:cargo/age@0.11.1" || !claims[1].Exact {
		t.Fatalf("claim[1] = %+v", claims[1])
	}
}

func TestCollectJarAndNestedJar(t *testing.T) {
	inner := buildTestJar(t, map[string][]byte{
		"META-INF/maven/io.jsonwebtoken/jjwt-api/pom.properties": []byte("groupId=io.jsonwebtoken\nartifactId=jjwt-api\nversion=0.12.6\n"),
	})
	outer := buildTestJar(t, map[string][]byte{
		"META-INF/maven/io.jsonwebtoken/jjwt-impl/pom.properties": []byte("groupId=io.jsonwebtoken\nartifactId=jjwt-impl\nversion=0.12.6\n"),
		"BOOT-INF/lib/jjwt-api-0.12.6.jar":                        inner,
	})
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.jar"), outer, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "bad.jar"), []byte("PK\x03\x04 not a zip"), 0o644); err != nil {
		t.Fatal(err)
	}
	col, err := Collect(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(col.Artifacts) != 1 || col.Skipped != 1 {
		t.Fatalf("artifacts=%d skipped=%d, want 1 and 1", len(col.Artifacts), col.Skipped)
	}
	a := col.Artifacts[0]
	if a.hashCount() != 0 {
		t.Fatalf("jar should carry no native hashes, got %d", a.hashCount())
	}
	if len(a.Metadata) != 2 || a.Metadata[0].PURL != "pkg:maven/io.jsonwebtoken/jjwt-api@0.12.6" || a.Metadata[1].PURL != "pkg:maven/io.jsonwebtoken/jjwt-impl@0.12.6" {
		t.Fatalf("metadata = %+v", a.Metadata)
	}
}

func TestCollectElectronAsar(t *testing.T) {
	asar := buildTestAsar(t, map[string][]byte{
		"package.json":                                    []byte(`{"name":"my-app","version":"1.0.0"}`),
		"node_modules/jose/package.json":                  []byte(`{"name":"jose","version":"5.9.6"}`),
		"node_modules/@aws-crypto/sha256-js/package.json": []byte(`{"name":"@aws-crypto/sha256-js","version":"5.2.0"}`),
	})
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.asar"), asar, 0o644); err != nil {
		t.Fatal(err)
	}
	col, err := Collect(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(col.Artifacts) != 1 || col.Skipped != 0 {
		t.Fatalf("artifacts=%d skipped=%d, want 1 and 0", len(col.Artifacts), col.Skipped)
	}
	meta := col.Artifacts[0].Metadata
	if len(meta) != 2 || meta[0].PURL != "pkg:npm/%40aws-crypto/sha256-js@5.2.0" || meta[1].PURL != "pkg:npm/jose@5.9.6" {
		t.Fatalf("asar metadata = %+v", meta)
	}
}

func TestCollectPyInstallerMetadataAndEmbeddedBinary(t *testing.T) {
	tiny := tinyELF(t)
	bundle := buildTestPyInstaller(t, tiny, []struct {
		name string
		typ  byte
		data []byte
	}{
		{name: "cryptography-43.0.0.dist-info/METADATA", typ: 'x', data: []byte("Metadata-Version: 2.1\nName: cryptography\nVersion: 43.0.0\n\nBody\n")},
		{name: "libcrypto.so.3", typ: 'b', data: tiny},
	})
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "pyapp"), bundle, 0o755); err != nil {
		t.Fatal(err)
	}
	col, err := Collect(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(col.Artifacts) != 2 || col.Artifacts[0].ID != "pyapp" || col.Artifacts[1].ID != "pyapp!libcrypto.so.3" {
		t.Fatalf("artifacts = %+v, want pyapp and pyapp!libcrypto.so.3", col.Artifacts)
	}
	var gotCrypto, gotPy bool
	for _, m := range col.Artifacts[0].Metadata {
		if m.PURL == "pkg:pypi/cryptography@43.0.0" && m.Exact {
			gotCrypto = true
		}
		if m.Via == "pyinstaller-cookie" && !m.Exact && m.Version == "3.12" {
			gotPy = true
		}
	}
	if !gotCrypto || !gotPy {
		t.Fatalf("pyinstaller metadata = %+v", col.Artifacts[0].Metadata)
	}
	if len(col.Artifacts[1].Codesig) == 0 {
		t.Fatal("embedded native binary was not fingerprinted")
	}
}

func TestEnrichCryptoIncludesExactMetadata(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		purl, _ := req["purl"].(string)
		ver, _ := req["requirement"].(string)
		seen = append(seen, purl+"@"+ver)
		fmt.Fprintf(w, `{"status":{"status":"SUCCESS"},"info_code":"READY","data":[{"purl":%q,"version":%q,"finding_count":0,"findings":[]}]}`, purl, ver)
	}))
	defer srv.Close()

	client := newTestClient(t, srv.URL, "k")
	report := &Report{Artifacts: []ArtifactResult{
		{
			Path: "app.jar",
			Metadata: []features.Claim{
				{Via: "maven-pom-properties", Name: "io.jsonwebtoken:jjwt-impl", Version: "0.12.6", PURL: "pkg:maven/io.jsonwebtoken/jjwt-impl@0.12.6", Exact: true},
				{Via: "pyinstaller-cookie", Name: "python", Version: "3.12", Exact: false},
				{Via: "cargo-registry-path", Name: "age", Version: "0.11.1", PURL: "pkg:cargo/age@0.11.1", Exact: true},
				{Via: "maven-pom-properties", Name: "io.jsonwebtoken:jjwt-impl", Version: "0.12.6", PURL: "pkg:maven/io.jsonwebtoken/jjwt-impl@0.12.6", Exact: true}, // duplicate
			},
		},
	}}
	// Default EnrichCrypto keeps local metadata private (0 requests).
	if err := client.EnrichCrypto(t.Context(), report); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 0 {
		t.Fatalf("default EnrichCrypto leaked local metadata: %v", seen)
	}
	// Explicit opt-in sends exact metadata pins once each and skips non-exact claims.
	if err := client.EnrichCryptoWithOptions(t.Context(), report, CryptoOptions{IncludeMetadata: true}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(seen, ","); got != "pkg:maven/io.jsonwebtoken/jjwt-impl@0.12.6,pkg:cargo/age@0.11.1" {
		t.Fatalf("queried = %q, want exact maven and cargo pins once each", got)
	}
	if report.CryptoReachability.Incomplete() || report.CryptoReachability.SkippedDetections != 0 {
		t.Fatalf("unexpected report: %+v", report.CryptoReachability)
	}
}

func TestIdentifyCanceledContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	a, _ := Fingerprint("tiny", tinyELF(t))
	if _, err := Identify(ctx, newTestClient(t, srv.URL, "k"), &Collection{Artifacts: []*Artifact{a}}, 1); err == nil {
		t.Fatal("canceled context returned nil error")
	}
}
