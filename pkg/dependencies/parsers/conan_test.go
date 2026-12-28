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

package parsers

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func readConanFixture(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "conan", rel))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// conanEntry is the part of a LocalPurl these tests compare.
type conanEntry struct {
	Purl        string
	Requirement string
	Scope       string
	Dev         bool
}

func conanEntries(d *LocalDependency) []conanEntry {
	out := make([]conanEntry, 0, len(d.Purls))
	for _, p := range d.Purls {
		out = append(out, conanEntry{p.Purl, p.Requirement, p.Scope, p.Dev})
	}
	return out
}

func TestParseConanRef(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want conanRef
		ok   bool
	}{
		{"zlib/1.3.1", conanRef{name: "zlib", version: "1.3.1"}, true},
		{"  zlib/1.3.1  ", conanRef{name: "zlib", version: "1.3.1"}, true},
		{"zlib/1.2.13#abc123", conanRef{name: "zlib", version: "1.2.13"}, true},
		{"zlib/1.2.13#abc123%1650538915.154", conanRef{name: "zlib", version: "1.2.13"}, true},
		{"mylib/2.4.0@acme/stable", conanRef{name: "mylib", version: "2.4.0", user: "acme", channel: "stable"}, true},
		{"mylib/2.4.0@acme/stable#rev%1.5", conanRef{name: "mylib", version: "2.4.0", user: "acme", channel: "stable"}, true},
		{"mylib/2.4.0@_/_", conanRef{name: "mylib", version: "2.4.0"}, true},
		{"mylib/2.4.0@", conanRef{name: "mylib", version: "2.4.0"}, true},
		{"mylib/2.4.0@acme", conanRef{name: "mylib", version: "2.4.0", user: "acme"}, true},
		{"mylib/2.4.0@_/stable", conanRef{name: "mylib", version: "2.4.0", channel: "stable"}, true},
		{"OpenCV/2.4.10@phil/stable", conanRef{name: "OpenCV", version: "2.4.10", user: "phil", channel: "stable"}, true},
		{"poco/[>1.0 <1.9]", conanRef{name: "poco", rng: ">1.0 <1.9"}, true},
		{"poco/[>1.0 <1.9]@acme/stable", conanRef{name: "poco", rng: ">1.0 <1.9", user: "acme", channel: "stable"}, true},
		{"fmt/[~10.1, include_prerelease]", conanRef{name: "fmt", rng: "~10.1, include_prerelease"}, true},
		{"zlib/[*]", conanRef{name: "zlib", rng: "*"}, true},
		{"libsodium/1.0.18+cci.1", conanRef{name: "libsodium", version: "1.0.18+cci.1"}, true},

		{"", conanRef{}, false},
		{"zlib", conanRef{}, false},
		{"zlib/", conanRef{}, false},
		{"/1.0", conanRef{}, false},
		{"zlib/[]", conanRef{}, false},
		{"zlib/1.0/extra", conanRef{}, false},
		{"zlib/1.0@bad user/chan", conanRef{}, false},
		{"zlib/1 0", conanRef{}, false},
		{"[requires]", conanRef{}, false},
	}
	for _, tc := range tests {
		got, ok := parseConanRef(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("parseConanRef(%q) = %+v, %v; want %+v, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestConanRefPurl(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ref  conanRef
		want string
	}{
		{conanRef{name: "zlib", version: "1.3.1"}, "pkg:conan/zlib@1.3.1"},
		{conanRef{name: "poco", rng: ">1.0 <1.9"}, "pkg:conan/poco"},
		// The purl spec names the qualifiers "user" and "channel"; they sort by key.
		{conanRef{name: "openssl", version: "3.0.3", user: "bincrafters", channel: "stable"}, "pkg:conan/openssl@3.0.3?channel=stable&user=bincrafters"},
		{conanRef{name: "mylib", version: "1.0", user: "acme"}, "pkg:conan/mylib@1.0?user=acme"},
		{conanRef{name: "mylib", version: "1.0", channel: "stable"}, "pkg:conan/mylib@1.0?channel=stable"},
		{conanRef{name: "mylib", version: "1.0", user: "a+b", channel: "c"}, "pkg:conan/mylib@1.0?channel=c&user=a%2Bb"},
	}
	for _, tc := range tests {
		if got := tc.ref.purl(); got != tc.want {
			t.Errorf("purl(%+v) = %q, want %q", tc.ref, got, tc.want)
		}
	}
}

func TestParseConanfileTxtFixture(t *testing.T) {
	t.Parallel()
	got, err := ParseConanfileTxt(readConanFixture(t, "app/conanfile.txt"), "conanfile.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got.FileType != FileTypeManifest {
		t.Errorf("FileType = %q, want manifest", got.FileType)
	}
	want := []conanEntry{
		{"pkg:conan/zlib@1.3.1", "1.3.1", "requires", false},
		{"pkg:conan/openssl", ">=3.0 <4", "requires", false},
		{"pkg:conan/boost@1.83.0", "1.83.0", "requires", false},
		{"pkg:conan/fmt", "~10.1, include_prerelease", "requires", false},
		{"pkg:conan/mylib@2.4.0?channel=stable&user=acme", "2.4.0", "requires", false},
		{"pkg:conan/legacy@1.0", "1.0", "requires", false},
		{"pkg:conan/cmake", ">=3.25", "tool_requires", true},
		{"pkg:conan/ninja@1.11.1", "1.11.1", "tool_requires", true},
		{"pkg:conan/gtest@1.14.0", "1.14.0", "test_requires", true},
	}
	if g := conanEntries(got); !reflect.DeepEqual(g, want) {
		t.Errorf("entries\n got %+v\nwant %+v", g, want)
	}

	lines := map[string]int{}
	texts := map[string]string{}
	for _, p := range got.Purls {
		lines[p.Purl] = p.Line
		texts[p.Purl] = p.DeclaredText
	}
	if lines["pkg:conan/zlib@1.3.1"] != 3 || lines["pkg:conan/gtest@1.14.0"] != 15 {
		t.Errorf("lines = %v", lines)
	}
	if texts["pkg:conan/openssl"] != "openssl/[>=3.0 <4]        # any 3.x" {
		t.Errorf("DeclaredText = %q", texts["pkg:conan/openssl"])
	}
}

func TestParseConanfileTxtCases(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		content string
		want    []conanEntry
	}{
		{"empty", "", []conanEntry{}},
		{"comments only", "# nothing\n\n   # here\n", []conanEntry{}},
		{
			name:    "conan 1 build_requires",
			content: "[requires]\nzlib/1.2.11@\n[build_requires]\ncmake/3.15.5@\n",
			want: []conanEntry{
				{"pkg:conan/zlib@1.2.11", "1.2.11", "requires", false},
				{"pkg:conan/cmake@3.15.5", "3.15.5", "build_requires", true},
			},
		},
		{
			name:    "windows line endings and a byte order mark",
			content: "\xef\xbb\xbf[requires]\r\nzlib/1.3.1\r\n\r\n[tool_requires]\r\nninja/1.11.1\r\n",
			want: []conanEntry{
				{"pkg:conan/zlib@1.3.1", "1.3.1", "requires", false},
				{"pkg:conan/ninja@1.11.1", "1.11.1", "tool_requires", true},
			},
		},
		{
			name:    "a repeated requirement is listed once, in its own scope",
			content: "[requires]\nzlib/1.3.1\nzlib/1.3.1\n[tool_requires]\nzlib/1.3.1\n",
			want: []conanEntry{
				{"pkg:conan/zlib@1.3.1", "1.3.1", "requires", false},
				{"pkg:conan/zlib@1.3.1", "1.3.1", "tool_requires", true},
			},
		},
		{
			name:    "an inline comment after a recipe revision",
			content: "[requires]\nzlib/1.2.13#abc #pinned\n",
			want:    []conanEntry{{"pkg:conan/zlib@1.2.13", "1.2.13", "requires", false}},
		},
		{
			name:    "lines that are not references are skipped, the rest is read",
			content: "[requires]\nzlib\n=== broken ===\nfmt/10.2.1\n",
			want:    []conanEntry{{"pkg:conan/fmt@10.2.1", "10.2.1", "requires", false}},
		},
		{
			name:    "a requirement outside a section is not read",
			content: "zlib/1.3.1\n[generators]\nfmt/10.2.1\n[nonsense\nboost/1.83.0\n",
			want:    []conanEntry{},
		},
		{
			name:    "an unknown section does not leak into the previous one",
			content: "[requires]\nzlib/1.3.1\n[imports]\nbin, *.dll -> ./bin\n[options]\nzlib/*:shared=True\n",
			want:    []conanEntry{{"pkg:conan/zlib@1.3.1", "1.3.1", "requires", false}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseConanfileTxt([]byte(tc.content), "conanfile.txt")
			if err != nil {
				t.Fatal(err)
			}
			if g := conanEntries(got); !reflect.DeepEqual(g, tc.want) {
				t.Errorf("entries\n got %+v\nwant %+v", g, tc.want)
			}
		})
	}
}

func TestParseConanLockV2Fixture(t *testing.T) {
	t.Parallel()
	got, err := ParseConanLock(readConanFixture(t, "v2/conan.lock"), "conan.lock")
	if err != nil {
		t.Fatal(err)
	}
	if got.FileType != FileTypeLockfile {
		t.Errorf("FileType = %q, want lockfile", got.FileType)
	}
	// Exact versions, no revision or timestamp. config_requires holds configuration
	// packages, not code, and is not listed.
	want := []conanEntry{
		{"pkg:conan/zstd@1.5.5", "1.5.5", "requires", false},
		{"pkg:conan/zlib@1.3.1", "1.3.1", "requires", false},
		{"pkg:conan/openssl@3.2.1", "3.2.1", "requires", false},
		{"pkg:conan/mylib@2.4.0?channel=stable&user=acme", "2.4.0", "requires", false},
		{"pkg:conan/boost@1.83.0", "1.83.0", "requires", false},
		{"pkg:conan/fmt@10.2.1", "10.2.1", "requires", false},
		{"pkg:conan/ninja@1.11.1", "1.11.1", "build_requires", true},
		{"pkg:conan/cmake@3.28.1", "3.28.1", "build_requires", true},
		{"pkg:conan/zlib@1.3.1", "1.3.1", "build_requires", true},
		{"pkg:conan/acme-recipes@1.2.0", "1.2.0", "python_requires", true},
	}
	if g := conanEntries(got); !reflect.DeepEqual(g, want) {
		t.Errorf("entries\n got %+v\nwant %+v", g, want)
	}

	// zlib is locked in both contexts: each entry has the line of its own section.
	var zlibLines []int
	for _, p := range got.Purls {
		if p.Purl == "pkg:conan/zlib@1.3.1" {
			zlibLines = append(zlibLines, p.Line)
			if p.DeclaredText == "" {
				t.Error("DeclaredText is empty")
			}
		}
	}
	if !reflect.DeepEqual(zlibLines, []int{5, 14}) {
		t.Errorf("zlib lines = %v, want [5 14]", zlibLines)
	}
}

func TestParseConanLockV1Fixture(t *testing.T) {
	t.Parallel()
	got, err := ParseConanLock(readConanFixture(t, "v1/conan.lock"), "conan.lock")
	if err != nil {
		t.Fatal(err)
	}
	// Node 0 is the project (conanfile.txt, no reference). zlib (1) and openssl (2) are runtime.
	// cmake (4) is a root build requirement, libarchive (5) is a tool's dependency and zlib (3)
	// is what that tool's dependency needs: none is shipped.
	want := []conanEntry{
		{"pkg:conan/zlib@1.2.13", "1.2.13", "requires", false},
		{"pkg:conan/openssl@1.1.1t?channel=stable&user=acme", "1.1.1t", "requires", false},
		{"pkg:conan/zlib@1.2.13", "1.2.13", "build_requires", true},
		{"pkg:conan/cmake@3.25.3", "3.25.3", "build_requires", true},
		{"pkg:conan/libarchive@3.6.2", "3.6.2", "build_requires", true},
	}
	if g := conanEntries(got); !reflect.DeepEqual(g, want) {
		t.Errorf("entries\n got %+v\nwant %+v", g, want)
	}
	for _, p := range got.Purls {
		if p.Line == 0 {
			t.Errorf("%s has no line", p.Purl)
		}
	}
}

func TestParseConanLockV1SkipsTheProjectItself(t *testing.T) {
	t.Parallel()
	// A conanfile.py with a name and version is the root, and is not its own dependency.
	content := `{"graph_lock": {"nodes": {
  "0": {"ref": "app/1.0@acme/testing#rev", "requires": ["1"], "path": "conanfile.py", "context": "host"},
  "1": {"ref": "zlib/1.3.1", "context": "host"}}}, "version": "0.4"}`
	got, err := ParseConanLock([]byte(content), "conan.lock")
	if err != nil {
		t.Fatal(err)
	}
	want := []conanEntry{{"pkg:conan/zlib@1.3.1", "1.3.1", "requires", false}}
	if g := conanEntries(got); !reflect.DeepEqual(g, want) {
		t.Errorf("entries\n got %+v\nwant %+v", g, want)
	}
}

func TestParseConanLockV2Cases(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		content string
		want    []conanEntry
	}{
		{"no packages", `{"version": "0.5"}`, []conanEntry{}},
		{"null", `null`, []conanEntry{}},
		{"empty object", `{}`, []conanEntry{}},
		{
			name:    "a lockfile that also pins binaries lists [ref, {package ids}] pairs",
			content: `{"version":"0.5","requires":[["zlib/1.3.1#aaa%1.0",{"abc123":[{"prev":"x"}]}],"fmt/10.2.1"]}`,
			want: []conanEntry{
				{"pkg:conan/zlib@1.3.1", "1.3.1", "requires", false},
				{"pkg:conan/fmt@10.2.1", "10.2.1", "requires", false},
			},
		},
		{
			name:    "the same version at two revisions is one package",
			content: `{"requires":["zlib/1.3.1#aaa%1.0","zlib/1.3.1#bbb%2.0"]}`,
			want:    []conanEntry{{"pkg:conan/zlib@1.3.1", "1.3.1", "requires", false}},
		},
		{
			name:    "two versions of one package are both locked",
			content: `{"requires":["zlib/1.3.1#aaa","zlib/1.2.13#bbb"]}`,
			want: []conanEntry{
				{"pkg:conan/zlib@1.3.1", "1.3.1", "requires", false},
				{"pkg:conan/zlib@1.2.13", "1.2.13", "requires", false},
			},
		},
		{
			name:    "an entry that is not a reference is skipped",
			content: `{"requires":["zlib","fmt/10.2.1#r",42,null,{"a":1},[]]}`,
			want:    []conanEntry{{"pkg:conan/fmt@10.2.1", "10.2.1", "requires", false}},
		},
		{
			name:    "a range in a lock stays a requirement",
			content: `{"requires":["poco/[>1.0 <1.9]"]}`,
			want:    []conanEntry{{"pkg:conan/poco", ">1.0 <1.9", "requires", false}},
		},
		{
			name:    "overrides repeat references and are not packages",
			content: `{"requires":["zlib/1.3.1"],"overrides":{"zlib/1.2.13":["zlib/1.3.1"]}}`,
			want:    []conanEntry{{"pkg:conan/zlib@1.3.1", "1.3.1", "requires", false}},
		},
		{
			name:    "a byte order mark",
			content: "\xef\xbb\xbf{\"requires\":[\"zlib/1.3.1\"]}",
			want:    []conanEntry{{"pkg:conan/zlib@1.3.1", "1.3.1", "requires", false}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseConanLock([]byte(tc.content), "conan.lock")
			if err != nil {
				t.Fatal(err)
			}
			if g := conanEntries(got); !reflect.DeepEqual(g, tc.want) {
				t.Errorf("entries\n got %+v\nwant %+v", g, tc.want)
			}
		})
	}
}

func TestParseConanLockMalformed(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"not json":              `requires: zlib/1.3.1`,
		"truncated":             `{"requires": ["zlib/1.3.1"`,
		"an array":              `["zlib/1.3.1"]`,
		"requires is a string":  `{"requires": "zlib/1.3.1"}`,
		"requires is an object": `{"requires": {"a": "b"}}`,
		"graph_lock is a list":  `{"graph_lock": []}`,
		"nodes is a list":       `{"graph_lock": {"nodes": []}}`,
		"requires of a node":    `{"graph_lock": {"nodes": {"0": {"requires": "1"}}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseConanLock([]byte(content), "conan.lock")
			if err == nil {
				t.Fatalf("want an error, got %+v", got)
			}
			if got != nil {
				t.Errorf("an error came with a result: %+v", got)
			}
		})
	}
}

// TestConanParsersNeverPanic feeds every prefix of the fixtures, and a few cycles and
// oversized lines, to the parsers: input is untrusted, so the answer is a result or an
// error and never a crash.
func TestConanParsersNeverPanic(t *testing.T) {
	t.Parallel()
	inputs := map[string][]byte{
		"app/conanfile.txt": readConanFixture(t, "app/conanfile.txt"),
		"v2/conan.lock":     readConanFixture(t, "v2/conan.lock"),
		"v1/conan.lock":     readConanFixture(t, "v1/conan.lock"),
	}
	for name, data := range inputs {
		base := filepath.Base(name)
		for i := 0; i <= len(data); i++ {
			if _, err := ParseConan(data[:i], base); err != nil && base == "conanfile.txt" {
				t.Fatalf("%s[:%d]: conanfile.txt must not fail: %v", name, i, err)
			}
		}
	}
	cycle := `{"graph_lock":{"nodes":{"0":{"requires":["1"]},"1":{"ref":"a/1","requires":["2"]},"2":{"ref":"b/1","requires":["1","9"]}}}}`
	if _, err := ParseConanLock([]byte(cycle), "conan.lock"); err != nil {
		t.Errorf("cycle: %v", err)
	}
	selfRef := `{"graph_lock":{"nodes":{"1":{"ref":"a/1","requires":["1"]}}}}`
	if _, err := ParseConanLock([]byte(selfRef), "conan.lock"); err != nil {
		t.Errorf("self reference: %v", err)
	}
	long := make([]byte, 0, 1<<20)
	long = append(long, "[requires]\n"...)
	for range 1 << 20 {
		long = append(long, 'a')
	}
	if _, err := ParseConanfileTxt(long, "conanfile.txt"); err != nil {
		t.Errorf("long line: %v", err)
	}
}

func TestParseConanfilePyIsNotRead(t *testing.T) {
	t.Parallel()
	got, err := ParseConan(readConanFixture(t, "py/conanfile.py"), "conanfile.py")
	if !errors.Is(err, ErrConanfilePyNotSupported) {
		t.Fatalf("err = %v, want ErrConanfilePyNotSupported", err)
	}
	if got != nil {
		t.Errorf("got a result for a conanfile.py: %+v", got)
	}
}

func TestParseConanOtherFile(t *testing.T) {
	t.Parallel()
	got, err := ParseConan([]byte("x"), "other.txt")
	if err != nil || len(got.Purls) != 0 {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestParseConanReference(t *testing.T) {
	t.Parallel()
	name, version, ok := ParseConanReference("mylib/2.4.0@acme/stable#rev%1700000000.000")
	if !ok || name != "mylib" || version != "2.4.0" {
		t.Errorf("got %q, %q, %v", name, version, ok)
	}
	for _, in := range []string{"poco/[>1.0 <1.9]", "zlib", ""} {
		if _, _, ok := ParseConanReference(in); ok {
			t.Errorf("ParseConanReference(%q) is ok, want not: it has no exact version", in)
		}
	}
}
