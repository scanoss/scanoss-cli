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
	"bytes"
	"cmp"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/cpreproc"
	"github.com/scanoss/reach/fragbuild"
	gf "github.com/scanoss/reach/graphfrag"
	engine "github.com/scanoss/reach/vulnreach"
)

// The native group is C and C++ source copied into the project tree: the components a SCANOSS
// scan identifies by file match (--scan-results), as pkg:github purls. Their source is the copy
// in the tree, so they are always analyzed on this machine, never sent to the API. The project is
// its tree without those copies; each copy is a component of its own, linked to the project and
// to the other copies by symbol name in the stitch.

// WithInstances adds to closure the component copies of the scan that the native group analyzes:
// those with a pkg:github purl. A package copied at several versions is analyzed at the version
// of its largest copy, the others are skipped (version_conflict); a package copied twice at one
// version is analyzed from its largest copy. It returns the closure and the copies analyzed.
func WithInstances(closure Closure, instances []Instance) (Closure, []Instance) {
	var native []Instance
	for _, in := range instances {
		if purlType(in.Purl) == "github" && graphEcosystem(in.Purl) == EcosystemNative {
			in.Purl = canonicalPurl(in.Purl)
			native = append(native, in)
		}
	}
	// The largest copy first, then the outermost: it decides the version and is the one read.
	slices.SortStableFunc(native, func(a, b Instance) int {
		return cmp.Or(cmp.Compare(a.Purl, b.Purl), cmp.Compare(len(b.Files), len(a.Files)), cmp.Compare(depth(a.Root), depth(b.Root)), cmp.Compare(a.Root, b.Root))
	})
	out := closure
	out.Dependencies = slices.Clone(closure.Dependencies)
	out.Skipped = slices.Clone(closure.Skipped)
	var taken []Instance
	for _, in := range native {
		i := slices.IndexFunc(out.Dependencies, func(d appreach.Dependency) bool { return d.Purl == in.Purl })
		switch {
		case i < 0:
			out.Dependencies = append(out.Dependencies, appreach.Dependency{Purl: in.Purl, Version: in.Version, Direct: true})
			taken = append(taken, in)
		case out.Dependencies[i].Version != in.Version:
			if !slices.Contains(out.Skipped, Skipped{Purl: in.Purl, Version: in.Version, Reason: SkipVersionConflict}) {
				out.Skipped = append(out.Skipped, Skipped{Purl: in.Purl, Version: in.Version, Reason: SkipVersionConflict})
			}
		default:
			slog.Debug("component copied twice at one version; the largest copy is analyzed", "purl", in.Purl, "version", in.Version, "root", in.Root)
		}
	}
	slices.SortStableFunc(out.Dependencies, func(a, b appreach.Dependency) int { return cmp.Compare(a.Purl, b.Purl) })
	return out, taken
}

// locateInstance is the copy of purl at version in the project tree: its directory and the files
// the scan matched there, with their paths in the upstream repository.
func (s *Sources) locateInstance(purl, version string) (Located, error) {
	for _, in := range s.opts.Instances {
		if canonicalPurl(in.Purl) != purl || in.Version != version {
			continue
		}
		if in.Root == "." {
			return Located{}, noSource("the copy of %s@%s is the project tree itself", purl, version)
		}
		dir := filepath.Join(s.root, filepath.FromSlash(in.Root))
		loc := Located{Dir: dir, ImportPath: path.Base(moduleName(purl)), Version: version, UpstreamPaths: map[string]string{}}
		for _, f := range in.Files {
			rel, ok := strings.CutPrefix(cleanScanPath(f.Path), strings.TrimSuffix(in.Root, "/")+"/")
			if !ok || !isNativeSource(rel) {
				continue
			}
			abs := filepath.Join(dir, filepath.FromSlash(rel))
			if info, err := os.Stat(abs); err != nil || !info.Mode().IsRegular() {
				continue
			}
			loc.IncludeFiles = append(loc.IncludeFiles, abs)
			if f.OssPath != "" {
				loc.UpstreamPaths[rel] = strings.Trim(f.OssPath, "/")
			}
		}
		if len(loc.IncludeFiles) == 0 {
			return Located{}, noSource("no C or C++ file the scan matched to %s@%s is in the project tree under %s", purl, version, in.Root)
		}
		return loc, nil
	}
	return Located{}, noSource("%s@%s is not a component copy of the scan results (--scan-results)", purl, version)
}

// instanceFiles are the absolute paths of the files the scan attributes to the analyzed copies.
func (s *Sources) instanceFiles() map[string]bool {
	files := map[string]bool{}
	for _, in := range s.opts.Instances {
		if in.Root == "." {
			continue
		}
		for _, f := range in.Files {
			files[filepath.Join(s.root, filepath.FromSlash(cleanScanPath(f.Path)))] = true
		}
	}
	return files
}

func cleanScanPath(p string) string {
	return path.Clean(strings.TrimPrefix(strings.ReplaceAll(p, "\\", "/"), "./"))
}

// File extensions of C and C++ source. A .h header goes with the C sources when there are any.
var (
	cSourceExts   = map[string]bool{".c": true}
	cppSourceExts = map[string]bool{".cc": true, ".cp": true, ".cpp": true, ".cxx": true, ".c++": true, ".hh": true, ".hpp": true, ".hxx": true, ".h++": true}
)

func isNativeSource(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".h" || cSourceExts[ext] || cppSourceExts[ext]
}

// splitNative splits C and C++ files between the two parsers. A .h header that is C++ (a
// header-only C++ library such as cpp-httplib's httplib.h) goes with the C++ sources; any other
// .h goes with the C sources when there are any.
func splitNative(files []string) (c, cpp []string) {
	var headers []string
	for _, f := range files {
		switch ext := strings.ToLower(filepath.Ext(f)); {
		case ext == ".h" && isCppHeader(f):
			cpp = append(cpp, f)
		case ext == ".h":
			headers = append(headers, f)
		case cSourceExts[ext]:
			c = append(c, f)
		case cppSourceExts[ext]:
			cpp = append(cpp, f)
		}
	}
	if len(c) > 0 || len(cpp) == 0 {
		return append(c, headers...), cpp
	}
	return c, append(cpp, headers...)
}

// cppHeaderMarkers are lines only C++ writes: a namespace or class body, a template, or a C++
// standard header. A C header's extern "C" guard is not one.
var cppHeaderMarkers = regexp.MustCompile(`(?m)^\s*(namespace\s+[A-Za-z_][\w:]*\s*\{|template\s*<|class\s+[A-Za-z_]\w*[^;(]*\{|#\s*include\s*<(string|vector|map|memory|functional|iostream|sstream|fstream|thread|mutex|atomic|regex|array|utility|algorithm|cstdint|cstring|cstdlib|cstdio)>)`)

// isCppHeader reports whether the .h file is C++. Lines a C compiler skips (inside `#ifdef
// __cplusplus`, as a C library offers C++ helpers to C++ callers) do not count.
func isCppHeader(file string) bool {
	data, err := os.ReadFile(file)
	return err == nil && cppHeaderMarkers.Match(outsideCplusplus(data))
}

// cplusplusIf is a conditional a C compiler takes as false: `#ifdef __cplusplus`, `#if
// defined(__cplusplus)`, `#if __cplusplus >= 201103L`.
var cplusplusIf = regexp.MustCompile(`^\s*#\s*(ifdef\s+__cplusplus\b|if\s+(defined\s*\(?\s*)?__cplusplus\b)`)

// conditional matches the directives that open, switch or close a conditional block.
var conditional = regexp.MustCompile(`^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b`)

// outsideCplusplus is the source without the lines that only a C++ compiler reads.
func outsideCplusplus(data []byte) []byte {
	var out bytes.Buffer
	var cppOnly []bool // per open conditional: is its current branch read only by C++
	skipping := func() bool { return slices.Contains(cppOnly, true) }
	for line := range bytes.Lines(data) {
		if m := conditional.FindSubmatch(line); m != nil {
			switch string(m[1]) {
			case "if", "ifdef", "ifndef":
				cppOnly = append(cppOnly, cplusplusIf.Match(line))
			case "elif", "else":
				if n := len(cppOnly); n > 0 {
					cppOnly[n-1] = false
				}
			case "endif":
				if n := len(cppOnly); n > 0 {
					cppOnly = cppOnly[:n-1]
				}
			}
			continue
		}
		if !skipping() {
			out.Write(line)
		}
	}
	return out.Bytes()
}

// errNoNativeSource: a tree with no C or C++ file has no native graph.
var errNoNativeSource = errors.New("no C or C++ source")

// nativeExport builds the graph of the C and C++ files under dir with the parser of each. When
// both languages are present the two graphs are joined into one fragment read as C++: the
// stitch links a C++ fragment's calls by their qualified target, which for a C call is its bare
// name, as a C fragment's.
func nativeExport(dir, module string, files []string, includeTests bool) (*gf.GraphFragmentExport, error) {
	c, cpp := splitNative(files)
	var out *gf.GraphFragmentExport
	for _, part := range []struct {
		eco   string
		files []string
	}{{fragbuild.EcosystemCPP, cpp}, {fragbuild.EcosystemC, c}} {
		if len(part.files) == 0 {
			continue
		}
		pkg := callgraph.PackageDir{Dir: dir, ImportPath: module, IncludeFiles: part.files}
		graph, err := buildGraph(part.eco, dir, []callgraph.PackageDir{pkg}, nil, nil, includeTests)
		if err != nil {
			return nil, err
		}
		export := fragbuild.Build(fragbuild.Input{Graph: graph, Ecosystem: part.eco, RootModule: module, ProjectRoot: dir})
		if out == nil {
			out = &export
			continue
		}
		joinExport(out, &export)
	}
	if out == nil {
		return nil, errNoNativeSource
	}
	return out, nil
}

// joinExport adds the functions and calls of more to e.
func joinExport(e, more *gf.GraphFragmentExport) {
	for _, x := range []*gf.GraphFragmentExport{e, more} {
		x.RestoreElided()
		x.ExpandInternalEdges()
	}
	e.Functions = append(e.Functions, more.Functions...)
	e.InternalEdges = append(e.InternalEdges, more.InternalEdges...)
	e.ExternalCalls = append(e.ExternalCalls, more.ExternalCalls...)
	e.CallAnchors = append(e.CallAnchors, more.CallAnchors...)
	if len(more.SourceLines) > 0 && e.SourceLines == nil {
		e.SourceLines = map[string]map[int]string{}
	}
	for file, lines := range more.SourceLines {
		if e.SourceLines[file] == nil {
			e.SourceLines[file] = lines
		}
	}
}

// nativeProjectFiles are the C and C++ files of the project, without the component copies.
func nativeProjectFiles(root string, copies map[string]bool) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (d.Name() == ".git" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && isNativeSource(p) && !copies[p] {
			files = append(files, p)
		}
		return nil
	})
	return files, err
}

// nativeProjectCallSites is the project's C and C++ graph without the component copies, and nil
// when it has no C or C++ file.
func nativeProjectCallSites(root string, sources *Sources, includeTests bool) (*gf.GraphFragmentExport, error) {
	files, err := nativeProjectFiles(root, sources.instanceFiles())
	if err != nil {
		return nil, err
	}
	export, err := nativeExport(root, nativeModule(root), files, includeTests)
	if errors.Is(err, errNoNativeSource) {
		return &gf.GraphFragmentExport{SchemaVersion: gf.SchemaVersion}, nil
	}
	return export, err
}

// nativeModule is the module the project's own C and C++ functions are keyed under: the name of
// its directory.
func nativeModule(root string) string {
	return cmp.Or(filepath.Base(root), "project")
}

// nativeMacros are the function-like macros of the project's C and C++ files, its copies
// included: a call written through one links to what its body calls.
func nativeMacros(root string) map[string][]string {
	macros, err := cpreproc.FunctionMacrosInDir(root)
	if err != nil {
		slog.Warn("the C and C++ macros were not all read; calls through them may not link", "error", err)
	}
	return macros
}

// ReasonDefinedInProject: a copy's targets are not reached, but the project's own code (outside
// the copies) defines a function of the same name, a copy of the component the scan attributes to
// the project: its calls reach that one, which no card annotates.
const ReasonDefinedInProject = "defined_in_project"

// unreachableDefinedInProject makes unknown the unreachable verdicts of copies whose targets the
// project also defines (sbitx compiles its top-level mongoose.c while the scan found mongoose's
// web/src tree as the copy): unreachable would be said of code the project does not build.
func unreachableDefinedInProject(verdicts []engine.AdvisoryVerdict, project *gf.GraphFragmentExport) {
	if project == nil || len(project.Functions) == 0 {
		return
	}
	defined := map[string]bool{}
	for _, fn := range project.Functions {
		if name, _ := gf.NativeLinkName(fn.Key); name != "" {
			defined[name] = true
		}
	}
	for i := range verdicts {
		v := &verdicts[i]
		if v.Verdict != engine.Unreachable {
			continue
		}
		for _, t := range v.Targets {
			if slices.ContainsFunc(t.Resolved, func(key string) bool {
				name, _ := gf.NativeLinkName(key)
				return defined[name]
			}) {
				slog.Warn("the project defines a function an advisory targets in a copy; the verdict is unknown", "advisory", v.Advisory, "purl", v.Purl, "function", t.Function)
				v.Verdict, v.Reason = engine.Unknown, ReasonDefinedInProject
				break
			}
		}
	}
}

// nativeInput fills the native group's part of the engine input: where each copy's files are
// upstream, the macros, and the advisories known to affect the copies.
func nativeInput(in *engine.Input, root string, located map[engine.ComponentKey]Located, known map[string][]string) {
	in.NativeMacros = nativeMacros(root)
	for key, src := range located {
		if len(src.UpstreamPaths) == 0 {
			continue
		}
		if in.UpstreamPaths == nil {
			in.UpstreamPaths = map[engine.ComponentKey]map[string]string{}
		}
		in.UpstreamPaths[key] = src.UpstreamPaths
	}
	in.KnownAdvisories = knownByKey(in.Dependencies, known)
}

// knownByKey keeps the known advisories of deps, keyed as the engine takes them.
func knownByKey(deps []appreach.Dependency, known map[string][]string) map[engine.ComponentKey][]string {
	var out map[engine.ComponentKey][]string
	for _, d := range deps {
		if ids := known[d.Purl+"@"+d.Version]; len(ids) > 0 {
			if out == nil {
				out = map[engine.ComponentKey][]string{}
			}
			out[engine.ComponentKey{Purl: d.Purl, Version: d.Version}] = ids
		}
	}
	return out
}
