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
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/scanoss/reach/appreach"
	engine "github.com/scanoss/reach/vulnreach"
	"github.com/scanoss/reach/vulnreach/affected"
)

const (
	lz4Purl   = "pkg:github/lz4/lz4"
	zlibPurl  = "pkg:github/madler/zlib"
	lz4Advis  = "CVE-2021-3520"
	zlibAdvis = "CVE-2022-37434"
)

// nativeFixture copies testdata/native/app to a temporary directory, lets edit change it, and
// returns its root, the closure and options the command builds from its scan results
// (testdata/native/app.scan.json, rewritten by scan when not nil), and its cards.
func nativeFixture(t *testing.T, edit func(root string), scan func(string) string) (string, Closure, Options) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "app")
	src := filepath.Join("testdata", "native", "app")
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		dest := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
			return err
		}
		return os.WriteFile(dest, data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(root)
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "native", "app.scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if scan != nil {
		text = scan(text)
	}
	inv, err := ReadScanResults([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	found := InstancesOf(inv)
	closure, instances := WithInstances(Closure{}, found.Instances)
	cards, err := engine.LoadDir(filepath.Join("testdata", "native", "cards"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cards.Invalid) != 0 {
		t.Fatalf("invalid cards: %v", cards.Invalid)
	}
	return root, closure, Options{Cards: cards, Sources: SourceOptions{Instances: instances}, KnownAdvisories: found.Advisories}
}

func analyzeNative(t *testing.T, edit func(root string), scan func(string) string) *Report {
	t.Helper()
	root, closure, opts := nativeFixture(t, edit, scan)
	report, err := Analyze(context.Background(), root, closure, opts)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// compressOnly makes the application size a buffer with LZ4_compressBound and never decode.
func compressOnly(t *testing.T) func(root string) {
	return func(root string) {
		if err := os.RemoveAll(filepath.Join(root, "src", "codec")); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(root, "src", "main.c"), `#include "../third_party/lz4/lib/lz4.h"
int main(void) { return LZ4_compressBound(64); }
`)
	}
}

// The application decodes through a function in another directory: the stitch links its call to
// the vendored copy by symbol name and reaches both targets: the public decoder and the sink, a
// static of lib/lz4.c the card names by its upstream file. zlib is copied too, and the advisory
// the scan lists for it has no card.
func TestNativeVendoredLZ4Reachable(t *testing.T) {
	report := analyzeNative(t, nil, nil)
	v := verdictOf(t, report, lz4Advis)
	if v.Verdict != engine.Reachable || len(v.CallChains) == 0 {
		t.Fatalf("lz4: %+v", v)
	}
	var functions []string
	for _, f := range v.CallChains[0].Frames {
		functions = append(functions, f.Function)
	}
	want := []string{"app/src.main", "app/src/codec.unpack", "lz4/lib.LZ4_decompress_safe"}
	if !reflect.DeepEqual(functions, want) {
		t.Errorf("chain = %v, want %v", functions, want)
	}
	for _, target := range v.Targets {
		if target.Reachability != appreach.VerdictReachable || len(target.Resolved) != 1 {
			t.Errorf("target %s: %+v", target.Function, target)
		}
	}
	if v.Partial {
		t.Errorf("lz4 verdict is partial: %+v", v)
	}
	z := verdictOf(t, report, zlibAdvis)
	if z.Verdict != engine.NotAnalyzed || z.Reason != engine.ReasonNoCard || z.Purl != zlibPurl || z.Version != "1.2.11" {
		t.Errorf("zlib: %+v", z)
	}
	for _, g := range report.Graphs {
		if g.Purl == lz4Purl && !g.Graph {
			t.Errorf("lz4 has no graph: %+v", g)
		}
	}
}

// A C++ main calling the C decoder wrapper: the project's C and C++ graphs are joined into one
// fragment, and its calls still link to the C copy by name.
func TestNativeMixedCAndCppProject(t *testing.T) {
	report := analyzeNative(t, func(root string) {
		if err := os.Remove(filepath.Join(root, "src", "main.c")); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(root, "src", "main.cpp"), `extern "C" int unpack(const char* src, char* dst);
namespace app { int run() { char dst[64]; return unpack("frame", dst); } }
int main() { return app::run(); }
`)
	}, nil)
	v := verdictOf(t, report, lz4Advis)
	if v.Verdict != engine.Reachable || len(v.CallChains) == 0 {
		t.Fatalf("lz4: %+v", v)
	}
	if first := v.CallChains[0].Frames[0]; !strings.HasSuffix(first.File, "main.cpp") {
		t.Errorf("chain starts at %s (%s), want the C++ main", first.Function, first.File)
	}
}

// A mixed C and C++ application decodes through a pointer to a vendored C++ component's base
// class: the project's C and C++ graphs are joined, and the stitch still dispatches the virtual
// call to the override the component defines (class hierarchy analysis over its recorded bases),
// while the project's C file links too.
func TestNativeCppBasePointerIntoVendoredComponent(t *testing.T) {
	root := filepath.Join(t.TempDir(), "app")
	files := map[string]string{
		"src/main.cpp": `#include "../third_party/zz/include/zz.hpp"
extern "C" int checksum(const char* s);
int run(zz::Codec* c, const char* s) { return c->decode(s) + checksum(s); }
int main() { return run(zz::make_codec(), "frame"); }
`,
		"src/checksum.c": `int checksum(const char* s) { return s[0]; }
`,
		"third_party/zz/include/zz.hpp": `namespace zz {
class Codec { public: virtual ~Codec() {} virtual int decode(const char* s); };
Codec* make_codec();
}
`,
		"third_party/zz/src/codec.cpp": `#include "../include/zz.hpp"
namespace zz {
class FrameCodec : public Codec { public: int decode(const char* s) override; };
static int unsafe_copy(const char* s) { return s[1]; }
int Codec::decode(const char* s) { return s[0]; }
int FrameCodec::decode(const char* s) { return unsafe_copy(s); }
Codec* make_codec() { return new FrameCodec(); }
}
`,
	}
	for name, body := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		writeFile(t, path, body)
	}
	key := engine.ComponentKey{Purl: "pkg:github/acme/zz", Version: "2.0.0"}
	instance := Instance{Purl: key.Purl, Version: key.Version, Root: "third_party/zz", MatchKinds: []string{MatchFile}, Files: []InstanceFile{
		{Path: "third_party/zz/include/zz.hpp", OssPath: "include/zz.hpp", MatchType: MatchFile},
		{Path: "third_party/zz/src/codec.cpp", OssPath: "src/codec.cpp", MatchType: MatchFile},
	}}
	closure, instances := WithInstances(Closure{}, []Instance{instance})
	card := &engine.Card{
		RuleID: engine.RuleIDPrefix + "CVE-TEST-ZZ", Advisory: "CVE-TEST-ZZ", PURL: key.Purl,
		Affected: affected.Affected{Versions: []string{key.Version}},
		Targets:  []engine.Target{{Function: "zz::FrameCodec::decode", File: "src/codec.cpp", Role: engine.RoleRootCause}},
	}
	report, err := Analyze(context.Background(), root, closure, Options{Cards: &engine.CardSet{Cards: []*engine.Card{card}}, Sources: SourceOptions{Instances: instances}})
	if err != nil {
		t.Fatal(err)
	}
	v := verdictOf(t, report, "CVE-TEST-ZZ")
	if v.Verdict != engine.Reachable || len(v.CallChains) == 0 {
		t.Fatalf("zz: %+v", v)
	}
	if first := v.CallChains[0].Frames[0]; !strings.HasSuffix(first.File, "main.cpp") {
		t.Errorf("chain starts at %s (%s), want the C++ project", first.Function, first.File)
	}
}

// An application that only sizes buffers with LZ4_compressBound never decodes. The copy's own
// lz4cli.c main does decode, but it is the component's code, not the project's.
func TestNativeVendoredLZ4CompressOnlyUnreachable(t *testing.T) {
	v := verdictOf(t, analyzeNative(t, compressOnly(t), nil), lz4Advis)
	if v.Verdict != engine.Unreachable {
		t.Fatalf("lz4: %+v", v)
	}
}

// A version the card's classified universe does not hold cannot be ruled out by version: without
// a chain it is unknown (affected_range_unknown), never unreachable.
func TestNativeUnmappedVersionUnknown(t *testing.T) {
	report := analyzeNative(t, compressOnly(t), func(s string) string {
		return strings.ReplaceAll(s, `"1.9.3"`, `"1.9.3-dev"`)
	})
	v := verdictOf(t, report, lz4Advis)
	if v.Verdict != engine.Unknown || v.Reason != engine.ReasonAffectedRangeUnknown || v.Version != "1.9.3-dev" {
		t.Fatalf("lz4: %+v", v)
	}
}

// A copy the scan results list whose files are not in the tree has no graph: its advisories are
// unknown (dependency_without_graph).
func TestNativeCopyNotInTree(t *testing.T) {
	report := analyzeNative(t, func(root string) {
		if err := os.RemoveAll(filepath.Join(root, "third_party", "lz4")); err != nil {
			t.Fatal(err)
		}
	}, nil)
	v := verdictOf(t, report, lz4Advis)
	if v.Verdict != engine.Unknown || v.Reason != engine.ReasonDependencyWithoutGraph {
		t.Fatalf("lz4: %+v", v)
	}
}

// In online mode the copies stay on this machine: nothing about them is sent to the reachability
// endpoint, the advisories the vulnerabilities API lists for them are known, and the verdicts
// are the offline ones.
func TestNativeOnlineMatchesOffline(t *testing.T) {
	for name, edit := range map[string]func(string){"decompress": nil, "compress-only": compressOnly(t)} {
		t.Run(name, func(t *testing.T) {
			offline := analyzeNative(t, edit, nil)
			api := newFakeAPI(t, http.StatusOK, func(req engine.Request) engine.Response {
				t.Errorf("the reachability endpoint was asked about %+v", req.Dependencies)
				return envelope(engine.InfoReady)
			})
			api.vulns = map[string][]fakeVuln{lz4Purl: {{CVE: lz4Advis}}, zlibPurl: {{CVE: zlibAdvis}}}
			// Online the advisories come from the API, not from the scan results.
			root, closure, opts := nativeFixture(t, edit, func(s string) string {
				var doc map[string]any
				_ = json.Unmarshal([]byte(s), &doc)
				delete(doc, "vulnerabilities")
				out, _ := json.Marshal(doc)
				return string(out)
			})
			if opts.KnownAdvisories != nil {
				t.Fatalf("the scan results still list advisories: %v", opts.KnownAdvisories)
			}
			online, err := AnalyzeOnline(context.Background(), root, closure, opts, OnlineOptions{Client: api.client(t)})
			if err != nil {
				t.Fatal(err)
			}
			if len(api.bodies) != 0 {
				t.Errorf("%d reachability requests were sent", len(api.bodies))
			}
			if online.Online == nil || online.Online.LocalDependencies != 2 || online.Online.ServerDependencies != 0 {
				t.Errorf("online stats: %+v", online.Online)
			}
			if got, want := verdictSummary(online), verdictSummary(offline); !reflect.DeepEqual(got, want) {
				t.Errorf("online verdicts %v, offline %v", got, want)
			}
		})
	}
}

func verdictSummary(r *Report) []string {
	var out []string
	for _, v := range r.Verdicts {
		out = append(out, v.Purl+"@"+v.Version+" "+v.Advisory+" "+string(v.Verdict)+" "+v.Reason)
	}
	return out
}

// WithInstances adds the pkg:github copies as direct dependencies: one version per package, from
// its largest copy, and the other versions skipped.
func TestWithInstances(t *testing.T) {
	file := func(n int) []InstanceFile { return make([]InstanceFile, n) }
	base := Closure{Dependencies: []appreach.Dependency{{Purl: "pkg:pypi/pyyaml", Version: "5.3"}}}
	closure, taken := WithInstances(base, []Instance{
		{Purl: "pkg:github/lz4/lz4", Version: "1.9.2", Root: "old/lz4", Files: file(2)},
		{Purl: "pkg:github/lz4/lz4", Version: "1.9.3", Root: "third_party/lz4", Files: file(5)},
		{Purl: "pkg:github/lz4/lz4", Version: "1.9.3", Root: "other/lz4", Files: file(3)},
		{Purl: "pkg:npm/left-pad", Version: "1.0.0", Root: "web/left-pad", Files: file(9)},
	})
	want := []appreach.Dependency{{Purl: "pkg:github/lz4/lz4", Version: "1.9.3", Direct: true}, {Purl: "pkg:pypi/pyyaml", Version: "5.3"}}
	if !reflect.DeepEqual(closure.Dependencies, want) {
		t.Errorf("dependencies = %+v", closure.Dependencies)
	}
	if want := []Skipped{{Purl: "pkg:github/lz4/lz4", Version: "1.9.2", Reason: SkipVersionConflict}}; !reflect.DeepEqual(closure.Skipped, want) {
		t.Errorf("skipped = %+v", closure.Skipped)
	}
	if len(taken) != 1 || taken[0].Root != "third_party/lz4" {
		t.Errorf("analyzed copies = %+v", taken)
	}
	if len(base.Dependencies) != 1 {
		t.Errorf("the closure passed in changed: %+v", base.Dependencies)
	}
}

// The scan names lz4 by its old owner (cyan4973/lz4) and the card sits under the current name.
// The advisory listed for the copy selects the card, and the copy is analyzed as with its own.
func TestNativeRenamedRepositoryTakesTheCard(t *testing.T) {
	renamed := func(scan string) string { return strings.ReplaceAll(scan, lz4Purl, "pkg:github/cyan4973/lz4") }
	v := verdictOf(t, analyzeNative(t, nil, renamed), lz4Advis)
	if v.Purl != "pkg:github/cyan4973/lz4" || v.Verdict != engine.Reachable || len(v.CallChains) == 0 {
		t.Fatalf("cyan4973/lz4: %+v", v)
	}

	// Without the advisory listed for the copy, a card of another name is not its card.
	unlisted := func(scan string) string {
		scan = strings.Replace(scan, `"purls": ["pkg:github/lz4/lz4@1.9.3"]`, `"purls": []`, 1)
		return renamed(scan)
	}
	for _, v := range analyzeNative(t, nil, unlisted).Verdicts {
		if v.Advisory == lz4Advis {
			t.Fatalf("a card of another name was taken without the advisory listed: %+v", v)
		}
	}
}

func TestRenamedCards(t *testing.T) {
	card := func(purl, advisory string, aliases ...string) *engine.Card {
		return &engine.Card{PURL: purl, Advisory: advisory, Aliases: aliases}
	}
	set := &engine.CardSet{Cards: []*engine.Card{
		card("pkg:github/lz4/lz4", "GHSA-lz4", "CVE-2021-3520"),
		card("pkg:github/radare/radare2", "CVE-2022-1"),
		card("pkg:github/acme/lz4-fork", "CVE-2023-1"),
		card("pkg:npm/lz4", "CVE-2024-1"),
		card("pkg:github/madler/zlib", "CVE-2022-37434"),
		// Two names file one flaw under different primary ids: the copy keeps its own card.
		card("pkg:github/libexpat/libexpat", "GHSA-expat", "CVE-2022-40674"),
		card("pkg:github/old/libexpat", "CVE-2022-40674"),
	}}
	deps := []appreach.Dependency{
		{Purl: "pkg:github/cyan4973/lz4", Version: "1.9.2"},
		{Purl: "pkg:github/radareorg/radare2", Version: "5.7.0"},
		{Purl: "pkg:github/madler/zlib", Version: "1.2.11"},
		{Purl: "pkg:github/old/libexpat", Version: "2.4.8"},
	}
	known := map[string][]string{
		// By alias; another name; another type; and one with no card at all.
		"pkg:github/cyan4973/lz4@1.9.2":      {"CVE-2021-3520", "CVE-2023-1", "CVE-2024-1", "CVE-2099-1"},
		"pkg:github/radareorg/radare2@5.7.0": {"CVE-2022-1"},
		// Its own card: not copied again.
		"pkg:github/madler/zlib@1.2.11": {"CVE-2022-37434"},
		"pkg:github/old/libexpat@2.4.8": {"CVE-2022-40674", "GHSA-expat"},
	}
	got := renamedCards(set, deps, known)
	var added []string
	for _, c := range got.Cards[len(set.Cards):] {
		added = append(added, c.PURL+" "+c.Advisory)
	}
	want := []string{"pkg:github/cyan4973/lz4 GHSA-lz4", "pkg:github/radareorg/radare2 CVE-2022-1"}
	if !reflect.DeepEqual(added, want) {
		t.Fatalf("copies = %v, want %v", added, want)
	}
	if set.Cards[0].PURL != "pkg:github/lz4/lz4" || len(set.Cards) != 7 {
		t.Fatalf("the card set given was changed: %+v", set.Cards)
	}
	if renamedCards(set, deps, nil) != set {
		t.Fatal("without known advisories the card set must be returned as is")
	}
}

// A chain reaches the decoder but the card's condition on its argument is decided not met (the
// application passes 64, the card names 65536): the advisory is conditional, never unreachable
// (reach v0.74.1). A narrow condition or a misread argument must not clear it.
func TestNativeConditionNotMetIsConditional(t *testing.T) {
	root, closure, opts := nativeFixture(t, nil, nil)
	src := filepath.Join("testdata", "native", "cards", "c", "github", "lz4", "lz4", "CVE-2021-3520.cards")
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	card := strings.Replace(string(raw), "    vuln:\n",
		"    conditions:\n      arg_value: {target: LZ4_decompress_safe, index: 3, in: [\"65536\"]}\n    vuln:\n", 1)
	dir := filepath.Join(t.TempDir(), "c", "github", "lz4", "lz4")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "CVE-2021-3520.cards"), card)
	cards, err := engine.LoadDir(filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(dir)))))
	if err != nil || len(cards.Invalid) != 0 {
		t.Fatalf("cards: %v %v", err, cards.Invalid)
	}
	opts.Cards = cards
	report, err := Analyze(context.Background(), root, closure, opts)
	if err != nil {
		t.Fatal(err)
	}
	v := verdictOf(t, report, lz4Advis)
	if v.Verdict != engine.Conditional || v.Reason != engine.ReasonConditionsNotMet || v.ConditionsOutcome != engine.NotMet {
		t.Fatalf("lz4: verdict %s (%s), outcome %s", v.Verdict, v.Reason, v.ConditionsOutcome)
	}
}

// A project that compiles its own copy of the component's code, one the scan attributes to the
// project (sbitx's top-level mongoose.c, while the scan found mongoose's web/src tree as the
// copy), calls those functions, not the copy's. The copy's targets read unreachable although the
// same functions are reached in the project: the verdict is unknown, defined_in_project.
func TestNativeTargetDefinedInProjectIsNotUnreachable(t *testing.T) {
	report := analyzeNative(t, func(root string) {
		if err := os.RemoveAll(filepath.Join(root, "src", "codec")); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(root, "src", "lz4_amalgamation.c"), `int LZ4_decompress_safe(const char* src, char* dst, int srcSize, int dstCapacity) { return src[0] + srcSize + dstCapacity; }
`)
		writeFile(t, filepath.Join(root, "src", "main.c"), `int LZ4_decompress_safe(const char* src, char* dst, int srcSize, int dstCapacity);
int main(void) { char dst[64]; return LZ4_decompress_safe("frame", dst, 5, 64); }
`)
	}, nil)
	v := verdictOf(t, report, lz4Advis)
	if v.Verdict != engine.Unknown || v.Reason != ReasonDefinedInProject {
		t.Fatalf("lz4: %s/%s, want unknown/%s", v.Verdict, v.Reason, ReasonDefinedInProject)
	}
}

// A header-only C++ component (cpp-httplib's httplib.h) has no .cpp file, only a .h. It is read
// with the C++ parser when the header is C++, so its namespaces, classes and inline members
// resolve: a card naming httplib::detail::read_chunked is reached from the project's server.
func TestNativeHeaderOnlyCppComponent(t *testing.T) {
	root := filepath.Join(t.TempDir(), "app")
	files := map[string]string{
		"serve.cc": `#include "ext/hl/hl.h"
int main() { hl::Server svr; return svr.listen(8080); }
`,
		"ext/hl/hl.h": `#pragma once
#include <string>
namespace hl {
namespace detail {
inline int read_chunked(const std::string& body) { return (int)body.size(); }
} // namespace detail
class Server {
public:
  int listen(int port) { return process(port); }
private:
  int process(int port) { std::string b(port, 'x'); return detail::read_chunked(b); }
};
} // namespace hl
`,
	}
	for name, body := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		writeFile(t, path, body)
	}
	key := engine.ComponentKey{Purl: "pkg:github/acme/hl", Version: "v0.12.6"}
	instance := Instance{Purl: key.Purl, Version: key.Version, Root: "ext/hl", MatchKinds: []string{MatchFile}, Files: []InstanceFile{
		{Path: "ext/hl/hl.h", OssPath: "hl.h", MatchType: MatchFile},
	}}
	closure, instances := WithInstances(Closure{}, []Instance{instance})
	card := &engine.Card{
		RuleID: engine.RuleIDPrefix + "CVE-TEST-HL", Advisory: "CVE-TEST-HL", PURL: key.Purl,
		Affected: affected.Affected{Versions: []string{key.Version}},
		Targets:  []engine.Target{{Function: "hl::detail::read_chunked", File: "hl.h", Role: engine.RoleRootCause}},
	}
	report, err := Analyze(context.Background(), root, closure, Options{Cards: &engine.CardSet{Cards: []*engine.Card{card}}, Sources: SourceOptions{Instances: instances}})
	if err != nil {
		t.Fatal(err)
	}
	if v := verdictOf(t, report, "CVE-TEST-HL"); v.Verdict != engine.Reachable {
		t.Fatalf("hl: %s/%s, targets %+v", v.Verdict, v.Reason, v.Targets)
	}
}

// A C header's C++ inside an `#ifdef __cplusplus` block (mimalloc.h's STL allocator) does not
// make it C++; a header whose C++ is unguarded is.
func TestIsCppHeaderIgnoresCplusplusBlocks(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]bool{
		"guarded.h": false,
		"plain.h":   true,
	}
	files := map[string]string{
		"guarded.h": "#ifndef MI_H\n#define MI_H\n#ifdef __cplusplus\nextern \"C\" {\n#endif\nvoid *mi_malloc(int n);\n#ifdef __cplusplus\n}\n#endif\n" +
			"#if defined(__cplusplus)\n#include <cstdint>\n#if __cplusplus >= 201103L\ntemplate<class T> struct alloc { T *p; };\n#endif\n#endif\n#endif\n",
		"plain.h": "#ifdef __cplusplus\n#include <cstdint>\n#endif\nnamespace httplib {\nint x;\n}\n",
	}
	for name, want := range cases {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(files[name]), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := isCppHeader(p); got != want {
			t.Errorf("isCppHeader(%s) = %v, want %v", name, got, want)
		}
	}
}
