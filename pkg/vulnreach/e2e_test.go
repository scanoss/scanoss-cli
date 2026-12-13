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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	engine "github.com/scanoss/reach/vulnreach"
	"github.com/scanoss/reach/vulnreach/affected"

	"github.com/scanoss/scanoss.go/pkg/sbom/depsource"
)

func TestMain(m *testing.M) {
	// reach logs every graph it builds at info through zerolog's global logger.
	zerolog.SetGlobalLevel(zerolog.WarnLevel)
	os.Exit(m.Run())
}

// analyzeFixture runs the whole offline pipeline on a testdata project: its manifests are
// resolved, its dependency sources are read from the project's own virtual environment, and its
// cards come from the fixture's cards directory. Nothing is downloaded.
func analyzeFixture(t *testing.T, name string) *Report {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, manifest := range []string{"requirements.txt", "go.mod", "package.json"} {
		if matches, _ := filepath.Glob(filepath.Join(root, manifest)); len(matches) > 0 {
			files = append(files, matches...)
		}
	}
	inv, failed := depsource.Inventory(context.Background(), root, depsource.Select(files), depsource.Options{})
	if len(failed) != 0 {
		t.Fatalf("manifests failed: %v", failed)
	}
	cards, err := engine.LoadDir(filepath.Join(root, "cards"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cards.Invalid) != 0 {
		t.Fatalf("invalid cards: %v", cards.Invalid)
	}
	report, err := Analyze(context.Background(), root, ClosureOf(inv), Options{Cards: cards, Sources: SourceOptions{GoModCache: filepath.Join(root, "..", "gomodcache")}})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func verdictOf(t *testing.T, report *Report, advisory string) engine.AdvisoryVerdict {
	t.Helper()
	for _, v := range report.Verdicts {
		if v.Advisory == advisory {
			return v
		}
	}
	t.Fatalf("no verdict for %s in %+v", advisory, report.Verdicts)
	return engine.AdvisoryVerdict{}
}

// A Python project that loads YAML with an unsafe Loader: the load advisory is reachable through
// the project's own call chain; the dump_all advisory is in the installed PyYAML but the project
// never calls it, so it is unreachable; the advisory fixed before the installed version is no
// finding; markupsafe is declared and not installed, so its advisory is unknown and says why.
func TestAnalyzePythonProject(t *testing.T) {
	report := analyzeFixture(t, "pyproject")

	load := verdictOf(t, report, "GHSA-test-load")
	if load.Verdict != engine.Reachable || len(load.CallChains) == 0 {
		t.Fatalf("load: %+v", load)
	}
	// Each frame carries the call it makes and the source around it, the project's from the
	// project and PyYAML's from the virtual environment.
	for _, f := range load.CallChains[0].Frames {
		if f.Excerpt == nil {
			t.Errorf("frame %s (%s) has no excerpt: %s", f.Function, f.File, f.ExcerptUnavailable)
		}
	}
	if first := load.CallChains[0].Frames[0]; first.CallSiteLine != 6 ||
		!strings.Contains(first.Excerpt.Lines[first.Excerpt.FocusLine-first.Excerpt.StartLine], "yaml.load(text, Loader=yaml.UnsafeLoader)") {
		t.Errorf("project frame: %+v", first)
	}
	dump := verdictOf(t, report, "GHSA-test-dump")
	if dump.Verdict != engine.Unreachable {
		t.Errorf("dump_all: %+v", dump)
	}
	ms := verdictOf(t, report, "GHSA-test-markupsafe")
	if ms.Verdict != engine.Unknown || ms.Reason != engine.ReasonDependencyWithoutGraph {
		t.Errorf("markupsafe: %+v", ms)
	}
	for _, v := range report.Verdicts {
		if v.Advisory == "GHSA-test-fixed" {
			t.Errorf("an advisory fixed before the installed version is a finding: %+v", v)
		}
	}
	if len(report.NotAffectedVersion) != 1 || report.NotAffectedVersion[0].Advisory != "GHSA-test-fixed" {
		t.Errorf("not affected by version = %+v", report.NotAffectedVersion)
	}
}

// A Go project calling a vendored-in-the-module-cache dependency: Decode reaches the flaw
// through the project's main; Render is in the module but never called.
func TestAnalyzeGoProject(t *testing.T) {
	report := analyzeFixture(t, "goproject")
	if v := verdictOf(t, report, "GHSA-test-go-decode"); v.Verdict != engine.Reachable || len(v.CallChains) == 0 {
		t.Errorf("decode: %+v", v)
	}
	if v := verdictOf(t, report, "GHSA-test-go-render"); v.Verdict != engine.Unreachable {
		t.Errorf("render: %+v", v)
	}
}

func TestOfflineNPMBooleanProperty(t *testing.T) {
	cards := writeCards(t, map[string]string{"brush.cards": `format: scanoss-cards/3
rules:
  vuln.GHSA-test-paint:
    severity: LOW
    message: "Synthetic color switch"
    purl: pkg:npm/brush
    affected: [{introduced: "0", fixed: "2.0.0"}]
    targets:
      - {function: "brush/index.draw", role: root_cause}
    vuln:
      id: GHSA-test-paint
    conditions:
      arg_value: {target: brush/index.draw, index: 0, property: vivid, in: [true]}
`})
	for _, tc := range []struct {
		arg     string
		verdict engine.Verdict
		outcome engine.Outcome
	}{
		{"{vivid: true}", engine.Reachable, engine.Met},
		{"{vivid: false}", engine.Conditional, engine.NotMet},
		{"settings", engine.Conditional, engine.Undetermined},
	} {
		t.Run(tc.arg, func(t *testing.T) {
			root := t.TempDir()
			write := func(file, body string) { put(t, filepath.Join(root, file), body) }
			write("package.json", `{"name":"app","version":"1.0.0","dependencies":{"brush":"1.0.0"}}`)
			closure := fixtureClosure(t, root)
			write("index.js", `const brush = require("brush"); brush.draw(`+tc.arg+`);`)
			write("node_modules/brush/package.json", `{"name":"brush","version":"1.0.0","main":"index.js"}`)
			write("node_modules/brush/index.js", `exports.draw = function draw(options) { return options.vivid }`)
			report, err := Analyze(t.Context(), root, closure, Options{Cards: cards})
			if err != nil {
				t.Fatal(err)
			}
			v := verdictOf(t, report, "GHSA-test-paint")
			if v.Verdict != tc.verdict || v.ConditionsOutcome != tc.outcome {
				t.Errorf("got %s/%s, want %s/%s", v.Verdict, v.ConditionsOutcome, tc.verdict, tc.outcome)
			}
		})
	}
}

func TestOfflineNPMFactoryField(t *testing.T) {
	card := &engine.Card{RuleID: engine.RuleIDPrefix + "GHSA-test-paint", Advisory: "GHSA-test-paint", PURL: "pkg:npm/brush",
		Affected: affected.Affected{Versions: []string{"1.0.0"}},
		Targets:  []engine.Target{{Function: "brush/tools.render", Role: engine.RoleRootCause}}}
	for _, tc := range []struct {
		name, assignment string
		want             engine.Verdict
	}{
		{"same object", "state.b = new lib.Brush();", engine.Reachable},
		{"distinct object", "const other = lib.make(); other.b = new lib.Brush();", engine.Unreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(file, body string) { put(t, filepath.Join(root, file), body) }
			write("package.json", `{"name":"app","version":"1.0.0","dependencies":{"brush":"1.0.0"}}`)
			closure := fixtureClosure(t, root)
			write("index.js", `const brush = require("brush"); brush.draw();`)
			write("node_modules/brush/package.json", `{"name":"brush","version":"1.0.0","main":"index.js"}`)
			write("node_modules/brush/tools.js", `
				function Brush() {}
				function render() { return 1; }
				Brush.prototype.paint = render;
				function make() { return {b: null}; }
				module.exports = {make, Brush};`)
			write("node_modules/brush/index.js", `
				const lib = require("./tools");
				function draw() {
					const state = lib.make();
					`+tc.assignment+`
					if (state.b) return state.b.paint();
				}
				module.exports = {draw};`)
			report, err := Analyze(t.Context(), root, closure, Options{Cards: &engine.CardSet{Cards: []*engine.Card{card}}})
			if err != nil {
				t.Fatal(err)
			}
			if v := verdictOf(t, report, card.Advisory); v.Verdict != tc.want {
				t.Errorf("got %s (%s), want %s", v.Verdict, v.Reason, tc.want)
			}
		})
	}
}

// The inventory resolves the caller to its nested copy. The engine analyzes
// only the hoisted copy. Keep the positive signal, but flag that path.
func TestOfflineNPMNestedCopy(t *testing.T) {
	root := t.TempDir()
	write := func(file, body string) { put(t, filepath.Join(root, file), body) }
	const manifest = `{"name":"app","version":"1.0.0","dependencies":{"brush":"1.0.0","paint":"1.0.0"}}`
	write("package.json", manifest)
	write("package-lock.json", `{"name":"app","lockfileVersion":3,"packages":{
		"":`+manifest+`,
		"node_modules/brush":{"version":"1.0.0","dependencies":{"paint":"2.0.0"}},
		"node_modules/brush/node_modules/paint":{"version":"2.0.0"},
		"node_modules/paint":{"version":"1.0.0"}}}`)
	closure := fixtureClosure(t, root)
	write("index.js", `require("brush").draw();`)
	write("node_modules/brush/package.json", `{"name":"brush","version":"1.0.0","main":"index.js"}`)
	write("node_modules/brush/index.js", `const paint = require("paint"); exports.draw = function draw() { return paint.blue() }`)
	for dir, version := range map[string]string{"node_modules/paint": "1.0.0", "node_modules/brush/node_modules/paint": "2.0.0"} {
		write(dir+"/package.json", `{"name":"paint","version":"`+version+`","main":"index.js"}`)
		write(dir+"/index.js", `exports.blue = function blue() { return "blue" }`)
	}
	card := &engine.Card{RuleID: engine.RuleIDPrefix + "GHSA-test", Advisory: "GHSA-test", PURL: "pkg:npm/paint",
		Affected: affected.Affected{Versions: []string{"1.0.0", "2.0.0"}},
		Targets:  []engine.Target{{Function: "paint/index.blue", Role: engine.RoleRootCause}}}
	report, err := Analyze(t.Context(), root, closure, Options{Cards: &engine.CardSet{Cards: []*engine.Card{card}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.NPMCopyMismatches) != 1 || FailOnReachable.Count(report) != 1 || len(report.Verdicts) != 2 {
		t.Fatalf("report: %+v", report)
	}
	m := report.NPMCopyMismatches[0]
	if report.Verdicts[m.VerdictIndex].Version != "1.0.0" || m.LockedVersion != "2.0.0" {
		t.Errorf("mismatch: %+v", m)
	}
	if v := report.Verdicts[1-m.VerdictIndex]; v.Version != "2.0.0" || v.Verdict != engine.Unknown || v.Reason != SkipVersionConflict {
		t.Errorf("nested copy: %+v", v)
	}
}

func TestAnalyzeRubyTransitiveProject(t *testing.T) {
	cards := writeCards(t, map[string]string{"codec.cards": `format: scanoss-cards/3
rules:
  vuln.GHSA-test-ruby-decode:
    severity: HIGH
    message: "Unsafe Ruby decode"
    purl: pkg:gem/codec
    affected: [{introduced: "0", fixed: "2.0.0"}]
    targets:
      - {function: "lib.(Codec::Parser).unsafe_decode#1", role: root_cause}
    vuln:
      id: GHSA-test-ruby-decode
`})

	runCase := func(appCode string) engine.AdvisoryVerdict {
		root := t.TempDir()
		write := func(file, body string) { put(t, filepath.Join(root, file), body) }
		write("Gemfile", "source \"https://rubygems.org\"\ngem \"webframe\"\n")
		write("Gemfile.lock", `GEM
  remote: https://rubygems.org/
  specs:
    codec (1.2.0)
    webframe (1.0.0)
      codec (>= 1.0)

PLATFORMS
  ruby

DEPENDENCIES
  webframe
`)
		write("app/controllers/api_controller.rb", appCode)
		write("vendor/bundle/ruby/3.3.0/gems/codec-1.2.0/lib/codec.rb", `module Codec
  class Parser
    def self.parse_raw(input)
      unsafe_decode(input)
    end
    def self.unsafe_decode(data)
      data.to_s
    end
    def self.format_safe(data)
      data.strip
    end
  end
end
`)
		write("vendor/bundle/ruby/3.3.0/gems/webframe-1.0.0/lib/webframe.rb", `require "codec"
module WebFrame
  class Router
    def handle_body(body)
      Codec::Parser.parse_raw(body)
    end
    def handle_health(msg)
      Codec::Parser.format_safe(msg)
    end
  end
end
`)
		inv, failed := depsource.Inventory(context.Background(), root, []string{"Gemfile", "Gemfile.lock"}, depsource.Options{})
		if len(failed) != 0 {
			t.Fatalf("manifests failed: %v", failed)
		}
		report, err := Analyze(context.Background(), root, ClosureOf(inv), Options{Cards: cards})
		if err != nil {
			t.Fatal(err)
		}
		return verdictOf(t, report, "GHSA-test-ruby-decode")
	}

	vReach := runCase(`require "webframe"
class ApiController
  def post(body)
    r = WebFrame::Router.new
    r.handle_body(body)
  end
end
`)
	if vReach.Verdict != engine.Reachable || len(vReach.CallChains) == 0 {
		t.Fatalf("ruby transitive reachable: %+v", vReach)
	}

	vUnreach := runCase(`require "webframe"
class ApiController
  def health(msg)
    r = WebFrame::Router.new
    r.handle_health(msg)
  end
end
`)
	if vUnreach.Verdict != engine.Unreachable {
		t.Fatalf("ruby transitive unreachable: %+v", vUnreach)
	}
}

func TestAnalyzeCSharpTransitiveProject(t *testing.T) {
	cards := writeCards(t, map[string]string{"codec.cards": `format: scanoss-cards/3
rules:
  vuln.GHSA-test-cs-decode:
    severity: HIGH
    message: "Unsafe C# decode"
    purl: pkg:nuget/Acme.Codec
    affected: [{introduced: "0", fixed: "2.0.0"}]
    targets:
      - {function: "Acme.Codec.(JsonReader).UnsafeDecode#1", role: root_cause}
    vuln:
      id: GHSA-test-cs-decode
`})
	nugetSources := t.TempDir()
	put(t, filepath.Join(nugetSources, "Acme.Codec@1.2.0", "Parser.cs"), `namespace Acme.Codec
{
    public class JsonReader
    {
        public static string ParseRaw(string input) { return UnsafeDecode(input); }
        public static string UnsafeDecode(string data) { return data; }
        public static string FormatSafe(string data) { return data.Trim(); }
    }
}
`)
	put(t, filepath.Join(nugetSources, "Acme.Web@1.0.0", "Router.cs"), `using Acme.Codec;
namespace Acme.Web
{
    public class RequestRouter
    {
        public string HandleBody(string body) { return JsonReader.ParseRaw(body); }
        public string HandleHealth(string msg) { return JsonReader.FormatSafe(msg); }
    }
}
`)

	runCase := func(appCode string) engine.AdvisoryVerdict {
		root := t.TempDir()
		write := func(file, body string) { put(t, filepath.Join(root, file), body) }
		write("App.csproj", `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Acme.Web" Version="1.0.0" /></ItemGroup></Project>`)
		write("packages.lock.json", `{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Acme.Web": {
        "type": "Direct",
        "resolved": "1.0.0",
        "dependencies": { "Acme.Codec": "1.2.0" }
      },
      "Acme.Codec": {
        "type": "Transitive",
        "resolved": "1.2.0"
      }
    }
  }
}`)
		write("Program.cs", appCode)
		inv, failed := depsource.Inventory(context.Background(), root, []string{"App.csproj", "packages.lock.json"}, depsource.Options{})
		if len(failed) != 0 {
			t.Fatalf("manifests failed: %v", failed)
		}
		report, err := Analyze(context.Background(), root, ClosureOf(inv), Options{
			Cards:   cards,
			Sources: SourceOptions{NuGetDirs: []string{nugetSources}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return verdictOf(t, report, "GHSA-test-cs-decode")
	}

	vReach := runCase(`using Acme.Web;
namespace MyApp {
  public class Program {
    public static void Main(string[] args) {
      var r = new RequestRouter();
      r.HandleBody(args[0]);
    }
  }
}
`)
	if vReach.Verdict != engine.Reachable || len(vReach.CallChains) == 0 {
		t.Fatalf("csharp transitive reachable: %+v", vReach)
	}

	vUnreach := runCase(`using Acme.Web;
namespace MyApp {
  public class Program {
    public static void Main(string[] args) {
      var r = new RequestRouter();
      r.HandleHealth("ok");
    }
  }
}
`)
	if vUnreach.Verdict != engine.Unreachable {
		t.Fatalf("csharp transitive unreachable: %+v", vUnreach)
	}
}
