// SPDX-License-Identifier: MIT

// Command cms-replay tests the local miner/consumer boundary. See ../run-cms.sh.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/fragbuild"
	gf "github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/javaruntime"
	"github.com/scanoss/reach/skip"
	vr "github.com/scanoss/reach/vulnreach"
)

const (
	producer          = "reach-v0.79.0"
	expectedFragments = 7
)

type fixture struct {
	project, ecosystem, algorithm, cards string
	advisory, function                   string
	// Ordered so the last two components are the expected intermediary and target.
	deps []appreach.Dependency
}

var fixtures = []fixture{
	{
		project: "npm", ecosystem: fragbuild.EcosystemNode, algorithm: "graph-algo-node-23",
		cards: "cards/javascript/npm/qs", advisory: "GHSA-hrpp-h998-j3pp", function: "qs/lib/parse.exports",
		deps: []appreach.Dependency{
			{Purl: "pkg:npm/express", Version: "4.17.1", Direct: true, Requires: []string{"pkg:npm/body-parser", "pkg:npm/qs"}},
			{Purl: "pkg:npm/body-parser", Version: "1.19.0", Requires: []string{"pkg:npm/qs"}},
			{Purl: "pkg:npm/qs", Version: "6.7.0"},
		},
	},
	{
		project: "ruby", ecosystem: fragbuild.EcosystemRuby, algorithm: "graph-algo-rb-10",
		cards: "ruby-csharp-cards", advisory: "GHSA-486f-rjc8-qp9w",
		function: "lib::loofah::html5.(Loofah::HTML5::Scrub).scrub_css#1",
		deps: []appreach.Dependency{
			{Purl: "pkg:gem/rails-html-sanitizer", Version: "1.4.2", Direct: true, Requires: []string{"pkg:gem/loofah"}},
			{Purl: "pkg:gem/loofah", Version: "2.18.0"},
		},
	},
	{
		project: "csharp", ecosystem: fragbuild.EcosystemCSharp, algorithm: "graph-algo-cs-3",
		cards: "ruby-csharp-cards", advisory: "GHSA-5crp-9r3c-p9vr",
		function: "Newtonsoft.Json.Linq.(JToken).Parse#1",
		deps: []appreach.Dependency{
			{Purl: "pkg:nuget/Benchmark.JsonBridge", Version: "1.0.0", Direct: true, Requires: []string{"pkg:nuget/Newtonsoft.Json"}},
			{Purl: "pkg:nuget/Newtonsoft.Json", Version: "12.0.3"},
		},
	},
}

func main() {
	zerolog.SetGlobalLevel(zerolog.WarnLevel)
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "use run-cms.sh SOURCE_ROOT CMS_WORKER")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3], os.Args[4]); err != nil {
		fmt.Fprintln(os.Stderr, "cms-replay:", err)
		os.Exit(1)
	}
}

func run(root, sources, worker, work string) error {
	// No application is analyzed until all seven freshly produced graphs pass.
	fragments := make(map[vr.ComponentKey]vr.Fragment)
	for _, f := range fixtures {
		for _, dep := range f.deps {
			key := component(dep)
			dir, err := sourceDir(root, sources, key)
			if err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			frag, err := mine(worker, work, dir, f, key)
			if err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			fragments[key] = frag
		}
	}
	if len(fragments) != expectedFragments {
		return fmt.Errorf("expected %d distinct graphs, got %d", expectedFragments, len(fragments))
	}
	for _, f := range fixtures {
		cards, err := vr.LoadDir(filepath.Join(root, f.cards))
		if err != nil {
			return err
		}
		if len(cards.Invalid) != 0 {
			return cards.Invalid[0]
		}
		in := vr.Input{Dependencies: f.deps, Cards: cards, Fragments: map[vr.ComponentKey]vr.Fragment{}}
		for _, dep := range f.deps {
			key := component(dep)
			in.Fragments[key] = fragments[key]
		}
		for _, variant := range []struct {
			suffix string
			want   vr.Verdict
		}{
			{"reach", vr.Reachable}, {"unreach", vr.Unreachable},
		} {
			name := f.project + "-transitive-" + variant.suffix
			in.CallSites, err = callSites(filepath.Join(root, "projects", name), f.ecosystem)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			report, err := vr.Analyze(context.Background(), in)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if err := f.check(report, variant.want); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			fmt.Printf("cms-%s %s %s %s\n", name, component(f.deps[len(f.deps)-1]), f.advisory, variant.want)
		}
	}
	return nil
}

func component(dep appreach.Dependency) vr.ComponentKey {
	return vr.ComponentKey{Purl: dep.Purl, Version: dep.Version}
}

func sourceDir(root, sources string, key vr.ComponentKey) (string, error) {
	kind, name, _ := strings.Cut(key.Purl, "/")
	switch kind {
	case "pkg:npm":
		dir := filepath.Join(root, "projects/npm-transitive-reach/node_modules", name)
		raw, err := os.ReadFile(filepath.Join(dir, "package.json"))
		if err != nil {
			return "", err
		}
		var pkg struct{ Name, Version string }
		if err := json.Unmarshal(raw, &pkg); err != nil {
			return "", err
		}
		if pkg.Name != name || pkg.Version != key.Version {
			return "", fmt.Errorf("unexpected npm identity %s@%s", pkg.Name, pkg.Version)
		}
		return dir, nil
	case "pkg:gem":
		return filepath.Join(sources, "gems", name+"-"+key.Version), nil
	case "pkg:nuget":
		if name == "Benchmark.JsonBridge" {
			sources = root
		}
		return filepath.Join(sources, "nuget-sources", name+"@"+key.Version), nil
	}
	return "", fmt.Errorf("unknown package type %q", kind)
}

func mine(worker, work, dir string, f fixture, key vr.ComponentKey) (vr.Fragment, error) {
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return vr.Fragment{}, fmt.Errorf("missing source directory %s", dir)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	file := filepath.Join(work, filepath.Base(key.Purl)+".json")
	cmd := exec.CommandContext(ctx, worker, "mine-graph", "-ecosystem", f.ecosystem, "-workspace", dir, "-output", file)
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + work, "TMPDIR=" + work, "PATH=" + os.Getenv("PATH")}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return vr.Fragment{}, fmt.Errorf("mine-graph: %w", ctx.Err())
		}
		return vr.Fragment{}, fmt.Errorf("mine-graph: %w", err)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return vr.Fragment{}, err
	}
	return decode(raw, f, key)
}

func decode(raw []byte, f fixture, key vr.ComponentKey) (vr.Fragment, error) {
	var header struct {
		Schema string                       `json:"schema_version"`
		Meta   gf.GraphFragmentScanMetadata `json:"scan_metadata"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return vr.Fragment{}, err
	}
	m := header.Meta
	if header.Schema != "graph-fragment-1.42" || m.ToolName != "reach-miner" || m.ToolVersion != producer ||
		m.Ecosystem != f.ecosystem || m.GraphAlgoVersion != f.algorithm {
		return vr.Fragment{}, fmt.Errorf("unexpected fragment %s %s %s %s %s", header.Schema, m.ToolName, m.ToolVersion, m.Ecosystem, m.GraphAlgoVersion)
	}
	if f.ecosystem == fragbuild.EcosystemNode && m.RootModule != filepath.Base(key.Purl) {
		return vr.Fragment{}, fmt.Errorf("wrong npm graph module %q", m.RootModule)
	}
	frag, err := gf.DecodeFragment(key, raw)
	if err != nil {
		return vr.Fragment{}, err
	}
	if m.FunctionCount == 0 || len(frag.Functions) != m.FunctionCount ||
		len(frag.InternalEdges) != m.InternalEdges || len(frag.ExternalCalls) != m.ExternalCalls {
		return vr.Fragment{}, fmt.Errorf("empty or inconsistent graph counts")
	}
	fmt.Fprintf(os.Stderr, "cms %s %s %s functions=%d\n", key, m.ToolVersion, m.GraphAlgoVersion, m.FunctionCount)
	return frag, nil
}

func callSites(dir, eco string) (*gf.GraphFragmentExport, error) {
	mod := fragbuild.DetectRootModule(dir, eco)
	builder := callgraph.NewBuilderForEcosystem(eco, callgraph.NewParserForEcosystem(eco))
	patterns := skip.WithDefaultTestPatterns(skip.DefaultPatternsForTarget(dir))
	builder.SetSkipMatcher(skip.NewMatcher(patterns, true))
	if resolver := callgraph.NewTypeResolverForEcosystem(eco, javaruntime.Config{}); resolver != nil {
		builder.SetTypeResolver(resolver)
	}
	graph, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: mod}}, nil)
	if err != nil {
		return nil, err
	}
	doc := fragbuild.Build(fragbuild.Input{Graph: graph, Ecosystem: eco, RootModule: mod, ProjectRoot: dir})
	if len(doc.ExternalCalls) == 0 {
		return nil, fmt.Errorf("no application call sites")
	}
	return &doc, nil
}

func (f fixture) check(report *vr.Report, want vr.Verdict) error {
	if len(report.Verdicts) != 1 || len(report.NotAffectedVersion) != 0 {
		return fmt.Errorf("expected one verdict, got %d verdicts, %d fixed", len(report.Verdicts), len(report.NotAffectedVersion))
	}
	v := report.Verdicts[0]
	target := component(f.deps[len(f.deps)-1])
	if v.Purl != target.Purl || v.Version != target.Version || v.Advisory != f.advisory || v.Direct ||
		v.Partial || v.Reason != "" || v.Verdict != want {
		return fmt.Errorf("expected transitive %s %s %s; got %s@%s %s %s reason=%q direct=%t partial=%t",
			target, f.advisory, want, v.Purl, v.Version, v.Advisory, v.Verdict, v.Reason, v.Direct, v.Partial)
	}
	if !slices.ContainsFunc(v.Targets, func(t vr.TargetStatus) bool {
		return t.Function == f.function && slices.Contains(t.Resolved, f.function) && t.Reachability == string(want)
	}) {
		return fmt.Errorf("expected %s target %s", want, f.function)
	}
	if want == vr.Unreachable {
		if len(v.CallChains) != 0 {
			return fmt.Errorf("unexpected negative-case call chain")
		}
		return nil
	}
	via := component(f.deps[len(f.deps)-2])
	path := []string{"pkg:generic/project", via.String(), target.String()}
	for _, chain := range v.CallChains {
		if chain.Target != f.function || len(chain.Frames) == 0 || chain.Frames[len(chain.Frames)-1].Function != f.function {
			continue
		}
		var names []string
		for _, frame := range chain.Frames {
			names = append(names, frame.Component)
		}
		if slices.Equal(slices.Compact(names), path) {
			return nil
		}
	}
	return fmt.Errorf("missing chain through %v to %s", path, f.function)
}
