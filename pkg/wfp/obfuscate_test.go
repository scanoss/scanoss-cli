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

package wfp

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Ids are the path's position in sorted order plus its extension, and the reverse map turns
// each id back into the label an un-obfuscated scan would have sent. Sorting by label — not by
// the order the files were given — is what makes the ids stable across runs.
func TestNewObfuscatorAssignsSortedIDs(t *testing.T) {
	// Given out of order; sorted labels are alpha.h, sub/zeta.go, zeta.c.
	files := []string{"zeta.c", "alpha.h", "sub/zeta.go"}
	obf := NewObfuscator(files, "") // root "" => label == path verbatim

	want := map[string]string{
		"alpha.h":     "0.h",
		"sub/zeta.go": "1.go",
		"zeta.c":      "2.c",
	}
	for path, id := range want {
		if got, ok := obf.idFor(path); !ok || got != id {
			t.Errorf("idFor(%q) = %q, %v; want %q, true", path, got, ok, id)
		}
	}
	// The reverse map is the inverse: id -> label.
	wantReverse := map[string]string{"0.h": "alpha.h", "1.go": "sub/zeta.go", "2.c": "zeta.c"}
	if got := obf.ReverseMap(); !reflect.DeepEqual(got, wantReverse) {
		t.Errorf("ReverseMap() = %v; want %v", got, wantReverse)
	}
}

// An extensionless name keeps no suffix: the id is the bare sequence number, as scanoss.py does.
// A recognised extension is kept; an unrecognised one (.gz here) is dropped, not uploaded.
func TestNewObfuscatorExtensionlessID(t *testing.T) {
	obf := NewObfuscator([]string{"Makefile", "a.tar.gz", "src/main.go"}, "")
	// Sorted labels: Makefile, a.tar.gz, src/main.go.
	if got, _ := obf.idFor("Makefile"); got != "0" {
		t.Errorf("Makefile id = %q; want %q", got, "0")
	}
	// .gz is not a recognised source extension, so it is not kept.
	if got, _ := obf.idFor("a.tar.gz"); got != "1" {
		t.Errorf("a.tar.gz id = %q; want %q (unrecognised extension must be dropped)", got, "1")
	}
	if got, _ := obf.idFor("src/main.go"); got != "2.go" {
		t.Errorf("src/main.go id = %q; want %q", got, "2.go")
	}
}

// The extension an id keeps is uploaded, so it must never be the confidential part of a name.
// A suffix the matcher does not recognise — a client/product codename used as an extension, or
// a dotfile whose whole name is its "extension" — is dropped, leaving a bare numeric id.
func TestObfuscatorDoesNotLeakNameThroughExtension(t *testing.T) {
	cases := []struct {
		name   string
		wantID string
	}{
		{"deploy/Dockerfile.acmecorp", "0"}, // confidential suffix, not a real extension
		{"config.projectfalcon", "0"},       // ditto
		{".acmecorp", "0"},                  // dotfile: ext == base, no stem → bare id
		{".gitignore", "0"},                 // dotfile, unrecognised
		{"src/main.c", "0.c"},               // real extension kept
		{"README.md", "0.md"},               // real extension kept
	}
	for _, c := range cases {
		obf := NewObfuscator([]string{c.name}, "")
		id, _ := obf.idFor(c.name)
		if id != c.wantID {
			t.Errorf("idFor(%q) = %q; want %q", c.name, id, c.wantID)
		}
		// Belt and braces: no part of the stem may appear in the id.
		if stem := strings.TrimSuffix(filepath.Base(c.name), filepath.Ext(c.name)); stem != "" && strings.Contains(id, strings.TrimPrefix(stem, ".")) {
			t.Errorf("idFor(%q) = %q leaked the name stem", c.name, id)
		}
	}
}

// A file the obfuscator was not built from has no id, and a nil obfuscator is safe to query —
// the fingerprinter relies on both to decide whether to obfuscate.
func TestObfuscatorIDForUnknownAndNil(t *testing.T) {
	obf := NewObfuscator([]string{"a.c"}, "")
	if _, ok := obf.idFor("unknown.c"); ok {
		t.Error("idFor(unknown) reported an id")
	}
	var nilObf *Obfuscator
	if _, ok := nilObf.idFor("a.c"); ok {
		t.Error("nil obfuscator reported an id")
	}
	if nilObf.ReverseMap() != nil {
		t.Error("nil obfuscator ReverseMap is non-nil")
	}
}

// The obfuscated "file=" line must carry the opaque id, a zeroed size, and nothing of the real
// path or filename — the core privacy guarantee the feature exists for.
func TestGenerateFingerprintObfuscated(t *testing.T) {
	dir := t.TempDir()
	// A nested, identifying path: none of it may appear in the fingerprint.
	rel := filepath.Join("clientname", "secret_module.c")
	path := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	content := []byte(wfp2Source) // long enough to produce minutiae too
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	obf := NewObfuscator([]string{path}, dir)
	fp, err := generateFingerprint(path, dir, options{keepHeaders: true, obfuscator: obf})
	if err != nil {
		t.Fatalf("generateFingerprint: %v", err)
	}

	// The file= line is file=<16 hex>,0,<id> — size hidden, path replaced by the id "0.c".
	fileLine := strings.SplitN(fp.Fingerprint, "\n", 2)[0]
	if !regexp.MustCompile(`^file=[0-9a-f]{16},0,0\.c$`).MatchString(fileLine) {
		t.Errorf("obfuscated file= line = %q; want file=<hash>,0,0.c", fileLine)
	}
	// No part of the real path survives anywhere in the WFP.
	for _, leak := range []string{"clientname", "secret_module", rel, filepath.ToSlash(rel)} {
		if strings.Contains(fp.Fingerprint, leak) {
			t.Errorf("obfuscated WFP leaked %q:\n%s", leak, fp.Fingerprint)
		}
	}
	// The real byte count must not appear as the size field.
	if strings.Contains(fileLine, ","+itoa(len(content))+",") {
		t.Errorf("obfuscated file= line leaked the real size: %q", fileLine)
	}
}

// Off (nil obfuscator), the file= line is exactly today's: the real relative path and the real
// size. The feature is strictly additive.
func TestGenerateFingerprintNotObfuscatedByDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "main.c")
	content := []byte("int main(void){return 0;}\n")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	fp, err := generateFingerprint(path, dir, options{keepHeaders: true})
	if err != nil {
		t.Fatalf("generateFingerprint: %v", err)
	}
	fileLine := strings.SplitN(fp.Fingerprint, "\n", 2)[0]
	want := "file=" + fp.Hash + "," + itoa(len(content)) + ",main.c"
	if fileLine != want {
		t.Errorf("plain file= line = %q; want %q", fileLine, want)
	}
}

// Driven through the public Files entry point (the way the wfp and scan commands reach it): an
// obfuscated run leaks no filename, and the reverse map reconnects each emitted id to its path.
func TestFilesObfuscated(t *testing.T) {
	dir := t.TempDir()
	names := []string{"alpha.c", "beta.h"}
	var paths []string
	for _, n := range names {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte(wfp2Source), 0o644); err != nil {
			t.Fatalf("write %s: %v", n, err)
		}
		paths = append(paths, p)
	}

	obf := NewObfuscator(paths, dir)
	res := Files(paths, 2, dir, nil, WithObfuscation(obf))
	wfpText := string(res.WFP)

	for _, n := range names {
		if strings.Contains(wfpText, n) {
			t.Errorf("obfuscated WFP leaked filename %q:\n%s", n, wfpText)
		}
	}
	// Every id in the reverse map appears in the WFP, and maps back to a real name.
	for id, label := range obf.ReverseMap() {
		if !strings.Contains(wfpText, "file=") || !strings.Contains(wfpText, ","+id+"\n") {
			t.Errorf("id %q (for %q) not present as a file= label in the WFP", id, label)
		}
	}
}

// The map a saved WFP carries must round-trip exactly, or a later scan of that WFP restores the
// wrong paths (or none).
func TestWriteReadMapRoundTrip(t *testing.T) {
	m := map[string]string{"0.c": "src/a.c", "1.h": "include/b.h", "2": "Makefile"}
	var buf bytes.Buffer
	if err := WriteMap(&buf, m); err != nil {
		t.Fatalf("WriteMap: %v", err)
	}
	got, err := ReadMap(&buf)
	if err != nil {
		t.Fatalf("ReadMap: %v", err)
	}
	if !reflect.DeepEqual(got, m) {
		t.Errorf("round-trip mismatch:\n got %v\nwant %v", got, m)
	}
}

// itoa avoids importing strconv just for the two call sites above.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
