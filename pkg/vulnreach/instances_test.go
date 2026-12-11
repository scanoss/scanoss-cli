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
	"os"
	"reflect"
	"testing"

	"github.com/scanoss/scanoss.go/pkg/sbom"
)

const vendoredLZ4 = "testdata/scanresults/vendored-lz4.json"

func readInstances(t *testing.T, data []byte) ScanInventory {
	t.Helper()
	inv, err := ReadScanResults(data)
	if err != nil {
		t.Fatal(err)
	}
	return InstancesOf(inv)
}

// lz4 vendored under third_party/lz4, with one modified file, is one copy rooted there at the
// scan's version. A fork that redistributes lz4.c is a later candidate of that file and is not a
// copy; zlib, seen only in snippets of another file, is flagged.
func TestInstancesVendoredLZ4(t *testing.T) {
	data, err := os.ReadFile(vendoredLZ4)
	if err != nil {
		t.Fatal(err)
	}
	got := readInstances(t, data)
	want := ScanInventory{
		Instances: []Instance{{
			Purl: "pkg:github/lz4/lz4", Version: "v1.9.3", Root: "third_party/lz4",
			Files: []InstanceFile{
				{Path: "third_party/lz4/lib/lz4.c", OssPath: "lib/lz4.c", MatchType: MatchFile},
				{Path: "third_party/lz4/lib/lz4.h", OssPath: "lib/lz4.h", MatchType: MatchFile},
				{Path: "third_party/lz4/lib/lz4hc.c", OssPath: "lib/lz4hc.c", MatchType: MatchSnippet},
			},
			MatchKinds: []string{MatchFile, MatchSnippet},
		}},
		Flagged: []FlaggedComponent{{
			Purl: "pkg:github/madler/zlib", Version: "v1.2.11", Reason: FlagSnippetOnly,
			Files: []InstanceFile{{Path: "src/inflate_copy.c", OssPath: "inflate.c", MatchType: MatchSnippet}},
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("instances:\n got %+v\nwant %+v", got, want)
	}

	// The same scan through `scan --format raw` gives the same instances.
	inv, _ := ReadScanResults(data)
	raw, err := sbom.NewRawDocument(inv, sbom.RawMetadata{Tool: "test"}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if fromRaw := readInstances(t, []byte(raw)); !reflect.DeepEqual(fromRaw, want) {
		t.Errorf("from the raw inventory:\n got %+v\nwant %+v", fromRaw, want)
	}
	// And so does the scan envelope that wraps the result.
	env := `{"scan_id": "x", "status": "completed", "result": ` + string(data) + `}`
	if fromEnv := readInstances(t, []byte(env)); !reflect.DeepEqual(fromEnv, want) {
		t.Errorf("from the scan envelope:\n got %+v\nwant %+v", fromEnv, want)
	}
}

// Two versions of one component vendored side by side are two copies, each at its own root; a
// file of a copy matched under another layout folds into the copy it sits in.
func TestInstancesSeparateVersions(t *testing.T) {
	got := readInstances(t, []byte(`{
	  "files": [
	    {"path": "vendor/lz4-old/lib/lz4.c", "match_type": "file", "matches": [{"url_hash": "old", "oss_file_path": "lib/lz4.c"}]},
	    {"path": "vendor/lz4-old/lib/xxhash.c", "match_type": "file", "matches": [{"url_hash": "old", "oss_file_path": "xxhash.c"}]},
	    {"path": "vendor/lz4/lib/lz4.c", "match_type": "file", "matches": [{"url_hash": "new", "oss_file_path": "lib/lz4.c"}]}
	  ],
	  "components": {
	    "old": {"purls": ["pkg:github/lz4/lz4"], "version": "v1.8.0"},
	    "new": {"purls": ["pkg:github/lz4/lz4"], "version": "v1.9.4"}
	  }
	}`))
	type copyOf struct{ version, root string }
	var copies []copyOf
	for _, in := range got.Instances {
		copies = append(copies, copyOf{in.Version, in.Root})
	}
	want := []copyOf{{"v1.8.0", "vendor/lz4-old"}, {"v1.9.4", "vendor/lz4"}}
	if !reflect.DeepEqual(copies, want) || len(got.Flagged) != 0 {
		t.Fatalf("copies %+v, flagged %+v; want %+v", copies, got.Flagged, want)
	}
	if n := len(got.Instances[0].Files); n != 2 {
		t.Errorf("vendor/lz4-old holds %d files, want 2", n)
	}
}

// The same version vendored in two places is two copies; a copy that is the project itself is
// rooted at ".", and does not swallow the copies vendored below it; a file match without a
// version cannot be matched to advisories and is flagged.
func TestInstancesRootsAndVersions(t *testing.T) {
	got := readInstances(t, []byte(`{
	  "files": [
	    {"path": "a/zlib/inflate.c", "match_type": "file", "matches": [{"url_hash": "z", "oss_file_path": "inflate.c"}]},
	    {"path": "b/deps/zlib/inflate.c", "match_type": "file", "matches": [{"url_hash": "z", "oss_file_path": "inflate.c"}]},
	    {"path": "lib/foo.c", "match_type": "file", "matches": [{"url_hash": "self", "oss_file_path": "lib/foo.c"}]},
	    {"path": "zconf.h", "match_type": "file", "matches": [{"url_hash": "z", "oss_file_path": "zconf.h"}]},
	    {"path": "x/y.c", "match_type": "file", "matches": [{"url_hash": "nov", "oss_file_path": "y.c"}]}
	  ],
	  "components": {
	    "z": {"purls": ["pkg:github/madler/zlib"], "version": "v1.3"},
	    "self": {"purls": ["pkg:github/acme/foo"], "version": "2.0"},
	    "nov": {"purls": ["pkg:github/acme/noversion"]}
	  }
	}`))
	var roots []string
	for _, in := range got.Instances {
		roots = append(roots, in.Purl+" "+in.Root)
	}
	want := []string{"pkg:github/acme/foo .", "pkg:github/madler/zlib .", "pkg:github/madler/zlib a/zlib", "pkg:github/madler/zlib b/deps/zlib"}
	if !reflect.DeepEqual(roots, want) {
		t.Errorf("roots %q, want %q", roots, want)
	}
	if len(got.Flagged) != 1 || got.Flagged[0].Reason != FlagNoVersion || got.Flagged[0].Purl != "pkg:github/acme/noversion" {
		t.Errorf("flagged %+v, want acme/noversion: %s", got.Flagged, FlagNoVersion)
	}
}

// A raw inventory written before match_index cannot tell a file's origin from the forks that
// redistribute it: every candidate is taken, and the inventory says so.
func TestInstancesWithoutMatchOrder(t *testing.T) {
	data, err := os.ReadFile(vendoredLZ4)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := ReadScanResults(data)
	if err != nil {
		t.Fatal(err)
	}
	if InstancesOf(inv).NoMatchOrder {
		t.Fatal("a v3 result records the match order")
	}
	for i := range inv.Components {
		for j := range inv.Components[i].Evidence {
			inv.Components[i].Evidence[j].MatchIndex = nil
		}
	}
	got := InstancesOf(inv)
	if !got.NoMatchOrder || len(got.Instances) != 2 {
		t.Errorf("without match order: NoMatchOrder %v, %d instances; want true and 2 (lz4 and its fork)", got.NoMatchOrder, len(got.Instances))
	}
}

func TestReadScanResultsEmptyObjectIsEmptyInventory(t *testing.T) {
	// A scan that sent no file to SCANOSS (all cached, or the OSS scan skipped) is stored as {}.
	for _, in := range []string{`{}`, ` { } `} {
		inv, err := ReadScanResults([]byte(in))
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if len(inv.Components) != 0 {
			t.Errorf("%q: %d components, want none", in, len(inv.Components))
		}
		if got := InstancesOf(inv); len(got.Instances) != 0 || len(got.Flagged) != 0 {
			t.Errorf("%q: %+v, want an empty inventory", in, got)
		}
	}
}

func TestReadScanResultsRejects(t *testing.T) {
	for _, in := range []string{`not json`, `null`, `{"hello": 1}`, `{"status": "failed", "result": null}`} {
		if _, err := ReadScanResults([]byte(in)); err == nil {
			t.Errorf("%s: no error", in)
		}
	}
}

func TestInstanceRoot(t *testing.T) {
	for _, c := range []struct{ project, oss, want string }{
		{"third_party/lz4/lib/lz4.c", "lib/lz4.c", "third_party/lz4"},
		{"./third_party/lz4/lib/lz4.c", "/lib/lz4.c", "third_party/lz4"},
		{"lib/lz4.c", "lib/lz4.c", "."},
		{"src/lz4.c", "lib/lz4.c", "src"},
		{"src/mylz4.c", "lz4.c", "src"},
		{"lz4.c", "", "."},
	} {
		if got := instanceRoot(c.project, c.oss); got != c.want {
			t.Errorf("instanceRoot(%q, %q) = %q, want %q", c.project, c.oss, got, c.want)
		}
	}
}

// A public project's scan names the project itself as the primary match of the files it vendors
// (sbitx's mongoose, eml2sql's httplib.h): the KB holds the host repository with the copy in it.
// The copy is then taken from the later candidates: the one whose layout lines up under a
// directory of the project, or whose name is that directory's. A forked host (same layout, root
// ".") and a redistributor with another layout are not copies. The files so attributed under one
// directory are one copy, of one component at one version. A file other projects ship
// elsewhere that no candidate attributes is reported as unattributed, not silently dropped.
func TestInstancesHostProjectIsPrimary(t *testing.T) {
	got := readInstances(t, []byte(`{
	  "files": [
	    {"path": "main.c", "match_type": "file", "matches": [{"url_hash": "host", "oss_file_path": "main.c", "match_index": 0}, {"url_hash": "fork", "oss_file_path": "main.c", "match_index": 1}]},
	    {"path": "web/src/net.c", "match_type": "file", "matches": [
	      {"url_hash": "host", "oss_file_path": "web/src/net.c", "match_index": 0},
	      {"url_hash": "fork", "oss_file_path": "web/src/net.c", "match_index": 1},
	      {"url_hash": "mongoose", "oss_file_path": "src/net.c", "match_index": 2}]},
	    {"path": "ext/cpp-httplib-0.12.6/httplib.h", "match_type": "file", "matches": [
	      {"url_hash": "host", "oss_file_path": "httplib.h", "match_index": 0},
	      {"url_hash": "redist", "oss_file_path": "third_party/httplib.h", "match_index": 1},
	      {"url_hash": "httplib", "oss_file_path": "httplib.h", "match_index": 2}]},
	    {"path": "ext/nlohmann/json.hpp", "match_type": "file", "matches": [
	      {"url_hash": "host", "oss_file_path": "ext/nlohmann/json.hpp", "match_index": 0},
	      {"url_hash": "nlohmann", "oss_file_path": "single_include/nlohmann/json.hpp", "match_index": 2},
	      {"url_hash": "kismet", "oss_file_path": "nlohmann/json.hpp", "match_index": 4}]},
	    {"path": "web/src/dns.c", "match_type": "file", "matches": [
	      {"url_hash": "host", "oss_file_path": "web/src/dns.c", "match_index": 0},
	      {"url_hash": "mongoose", "oss_file_path": "src/dns.c", "match_index": 2}]},
	    {"path": "web/src/http.c", "match_type": "file", "matches": [
	      {"url_hash": "host", "oss_file_path": "web/src/http.c", "match_index": 0},
	      {"url_hash": "fork", "oss_file_path": "web/src/http.c", "match_index": 1}]},
	    {"path": "web/src/version.h", "match_type": "file", "matches": [
	      {"url_hash": "host", "oss_file_path": "web/src/version.h", "match_index": 0},
	      {"url_hash": "mongoose-old", "oss_file_path": "src/version.h", "match_index": 2}]},
	    {"path": "web/src/extra.c", "match_type": "file", "matches": [
	      {"url_hash": "host", "oss_file_path": "web/src/extra.c", "match_index": 0},
	      {"url_hash": "redist", "oss_file_path": "vendor/x/extra.c", "match_index": 1}]},
	    {"path": "ext/blob/blob.c", "match_type": "file", "matches": [
	      {"url_hash": "host", "oss_file_path": "ext/blob/blob.c", "match_index": 0},
	      {"url_hash": "redist", "oss_file_path": "vendor/b/blob.c", "match_index": 1}]}
	  ],
	  "components": {
	    "host": {"purls": ["pkg:github/acme/app"], "version": "1.0"},
	    "fork": {"purls": ["pkg:github/other/app"], "version": "2.0"},
	    "mongoose": {"purls": ["pkg:github/cesanta/mongoose"], "version": "7.9"},
	    "mongoose-old": {"purls": ["pkg:github/cesanta/mongoose"], "version": "7.8"},
	    "redist": {"purls": ["pkg:github/big/monorepo"], "version": "3.0"},
	    "httplib": {"purls": ["pkg:github/yhirose/cpp-httplib"], "version": "v0.12.6"},
	    "nlohmann": {"purls": ["pkg:github/nlohmann/json"], "version": "v3.11.2"},
	    "kismet": {"purls": ["pkg:github/kismetwireless/kismet"], "version": "2023"}
	  }
	}`))
	type copyOf struct{ purl, version, root string }
	var copies []copyOf
	for _, in := range got.Instances {
		copies = append(copies, copyOf{in.Purl, in.Version, in.Root})
	}
	want := []copyOf{
		{"pkg:github/acme/app", "1.0", "."},
		{"pkg:github/cesanta/mongoose", "7.9", "web"},
		{"pkg:github/nlohmann/json", "v3.11.2", "ext/nlohmann"},
		{"pkg:github/yhirose/cpp-httplib", "v0.12.6", "ext/cpp-httplib-0.12.6"},
	}
	if !reflect.DeepEqual(copies, want) {
		t.Errorf("copies:\n got %+v\nwant %+v", copies, want)
	}
	if n := len(got.Instances[0].Files); n != 2 {
		t.Errorf("the host keeps %d files, want 2 (main.c and the unattributed blob.c)", n)
	}
	// The mongoose copy is one copy at 7.9: version.h, which only 7.8 matched, extra.c, which
	// no candidate names, and http.c, which only the host and its fork have, are files of it.
	if n := len(got.Instances[1].Files); n != 5 {
		t.Errorf("the mongoose copy holds %d files, want 5: %+v", n, got.Instances[1].Files)
	}
	wantUnattributed := []UnattributedFile{{Path: "ext/blob/blob.c", Host: "pkg:github/acme/app"}}
	if !reflect.DeepEqual(got.Unattributed, wantUnattributed) {
		t.Errorf("unattributed:\n got %+v\nwant %+v", got.Unattributed, wantUnattributed)
	}
}

// A library vendored in its upstream layout is the primary match of its files at the project's
// root, like a host project. A redistributor that ships a file one directory shallower is not the
// copy: the library keeps it, and nothing is reported unattributed.
func TestInstancesUpstreamLayoutKeepsItsLibrary(t *testing.T) {
	got := readInstances(t, []byte(`{
	  "files": [
	    {"path": "main.c", "match_type": "file", "matches": [{"url_hash": "app", "oss_file_path": "main.c", "match_index": 0}]},
	    {"path": "util.c", "match_type": "file", "matches": [{"url_hash": "app", "oss_file_path": "util.c", "match_index": 0}]},
	    {"path": "include/nlohmann/json.hpp", "match_type": "file", "matches": [
	      {"url_hash": "nlohmann", "oss_file_path": "include/nlohmann/json.hpp", "match_index": 0},
	      {"url_hash": "kismet", "oss_file_path": "nlohmann/json.hpp", "match_index": 1}]},
	    {"path": "lib/common/xxhash.c", "match_type": "file", "matches": [
	      {"url_hash": "zstd", "oss_file_path": "lib/common/xxhash.c", "match_index": 0},
	      {"url_hash": "redist", "oss_file_path": "common/xxhash.c", "match_index": 1}]}
	  ],
	  "components": {
	    "app": {"purls": ["pkg:github/acme/app"], "version": "1.0"},
	    "nlohmann": {"purls": ["pkg:github/nlohmann/json"], "version": "v3.11.2"},
	    "kismet": {"purls": ["pkg:github/kismetwireless/kismet"], "version": "2023"},
	    "zstd": {"purls": ["pkg:github/facebook/zstd"], "version": "v1.5.5"},
	    "redist": {"purls": ["pkg:github/big/monorepo"], "version": "3.0"}
	  }
	}`))
	type copyOf struct{ purl, version, root string }
	var copies []copyOf
	for _, in := range got.Instances {
		copies = append(copies, copyOf{in.Purl, in.Version, in.Root})
	}
	want := []copyOf{
		{"pkg:github/acme/app", "1.0", "."},
		{"pkg:github/facebook/zstd", "v1.5.5", "."},
		{"pkg:github/nlohmann/json", "v3.11.2", "."},
	}
	if !reflect.DeepEqual(copies, want) {
		t.Errorf("copies:\n got %+v\nwant %+v", copies, want)
	}
	if len(got.Unattributed) != 0 {
		t.Errorf("unattributed: %+v, want none", got.Unattributed)
	}
}

// Evidence without a match_index, in a scan that records the order elsewhere, does not displace a
// file's primary match.
func TestInstancesPartialMatchOrder(t *testing.T) {
	zero := 0
	got := InstancesOf(sbom.Inventory{Components: []sbom.Component{
		{Purl: "pkg:github/big/monorepo", Version: "3.0", Evidence: []sbom.FileEvidence{{Path: "lz4.c", OssFilePath: "lz4.c", MatchType: MatchFile}}},
		{Purl: "pkg:github/lz4/lz4", Version: "v1.9.4", Evidence: []sbom.FileEvidence{{Path: "lz4.c", OssFilePath: "lz4.c", MatchType: MatchFile, MatchIndex: &zero}}},
	}})
	if len(got.Instances) != 1 || got.Instances[0].Purl != "pkg:github/lz4/lz4" {
		t.Errorf("instances: %+v, want the lz4 copy", got.Instances)
	}
}
