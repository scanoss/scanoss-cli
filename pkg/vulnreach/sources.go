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
	"archive/zip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/callgraph"
	pkgpurl "github.com/scanoss/reach/purl"
)

// ErrNoSource is wrapped by every Locate failure: the dependency's source is not on this
// machine, or not where the analysis looks. The dependency is then reported unknown.
var ErrNoSource = errors.New("dependency source not found")

// SourceOptions say where dependency sources are looked up. Every field is optional: an empty
// one takes the ecosystem's usual place.
type SourceOptions struct {
	// GoModCache is the Go module cache (default: go env GOMODCACHE).
	GoModCache string
	// PythonDirs are virtual environments, site-packages directories or unpacked wheels to read
	// installed distributions from, searched after the project's .venv, venv and $VIRTUAL_ENV.
	PythonDirs []string
	// VirtualEnv is the active virtual environment (default: $VIRTUAL_ENV).
	VirtualEnv string
	// CargoHome is Cargo's home (default: $CARGO_HOME, else ~/.cargo).
	CargoHome string
	// M2Repo is the local Maven repository (default: ~/.m2/repository).
	M2Repo string
	// GemDirs are RubyGems roots or gems/ directories to read installed gem sources from,
	// searched before vendor/bundle, $GEM_HOME, $GEM_PATH and ~/.gem.
	GemDirs []string
	// NuGetDirs are directories of unpacked NuGet C# sources (e.g. <pkg>@<ver> or <pkg>/<ver>),
	// searched before $NUGET_SOURCES for offline C# analysis.
	NuGetDirs []string
	// Instances are the component copies in the project tree the scan results found
	// (WithInstances): the source of a pkg:github dependency.
	Instances []Instance
}

// Located is the source of a dependency found on this machine.
type Located struct {
	// Dir is the directory the call graph is built from.
	Dir string
	// ImportPath is the package or module path the graph names the dependency by, when the
	// ecosystem needs one.
	ImportPath string
	// DistributionName and IncludeFiles describe a Python distribution that shares a directory
	// (site-packages) with others: only its own files are parsed.
	DistributionName string
	IncludeFiles     []string
	Version          string
	// Jar is the compiled artifact of a Java dependency, used to type the project's calls.
	Jar string
	// UpstreamPaths maps a file of a component copy, relative to Dir, to its path in the
	// component's repository, as the scan matched it.
	UpstreamPaths map[string]string
}

func (l Located) packageDir() callgraph.PackageDir {
	return callgraph.PackageDir{Dir: l.Dir, ImportPath: l.ImportPath, DistributionName: l.DistributionName, Version: l.Version, IncludeFiles: l.IncludeFiles}
}

// Sources finds the sources of dependencies where the ecosystems keep them on this machine:
//
//	npm    node_modules of the project (npm, yarn, and the pnpm virtual store)
//	Go     the module cache, else the project's vendor/
//	Python the installed distributions (RECORD) of the project's or the active virtual environment
//	Rust   Cargo's registry source cache, else the project's vendor/
//	Maven  the -sources.jar beside the artifact in the local Maven repository
//	Ruby   installed gem sources under vendor/bundle, .bundle, $GEM_HOME, $GEM_PATH, ~/.gem
//	NuGet  unpacked C# sources under $NUGET_SOURCES (online mode queries server-mined graphs)
//	GitHub the copy in the project tree the scan results found (C and C++)
//
// Nothing is downloaded and nothing is run, apart from reading go env GOMODCACHE.
type Sources struct {
	root string
	opts SourceOptions
	// tmp holds extracted sources jars; Close removes it.
	tmp string

	node   map[string]string // name@version -> package directory
	python map[string][]pythonDist
}

// NewSources returns the locator for the project at root.
func NewSources(root string, opts SourceOptions) *Sources {
	return &Sources{root: root, opts: opts}
}

// Close removes what the locator extracted.
func (s *Sources) Close() {
	if s.tmp != "" {
		_ = os.RemoveAll(s.tmp)
	}
}

// Locate returns the source of dep, or an error wrapping ErrNoSource that says where it looked.
func (s *Sources) Locate(ctx context.Context, dep appreach.Dependency) (Located, error) {
	name := moduleName(dep.Purl)
	switch purlType(dep.Purl) {
	case "npm":
		return s.locateNode(name, dep.Version)
	case "golang":
		return s.locateGo(ctx, name, dep.Version)
	case "pypi":
		return s.locatePython(name, dep.Version)
	case "cargo":
		return s.locateCargo(name, dep.Version)
	case "maven":
		return s.locateMaven(name, dep.Version)
	case "gem":
		return s.locateGem(name, dep.Version)
	case "nuget":
		return s.locateNuGet(name, dep.Version)
	case "github":
		return s.locateInstance(dep.Purl, dep.Version)
	}
	return Located{}, fmt.Errorf("%w: no source lookup for %s", ErrNoSource, purlType(dep.Purl))
}

func noSource(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNoSource, fmt.Sprintf(format, args...))
}

// moduleName is the name a registry knows a package by: the scoped npm name, the Go module path,
// "group:artifact" for Maven.
func moduleName(purl string) string {
	p, err := appreach.ParsePurl(purl)
	if err != nil {
		return purl
	}
	switch p.Type {
	case "maven":
		return p.Namespace + ":" + p.Name
	case "npm", "golang":
		if p.Namespace != "" {
			return p.Namespace + "/" + p.Name
		}
	}
	return p.Name
}

// ---- npm

func (s *Sources) locateNode(name, version string) (Located, error) {
	if s.node == nil {
		s.node = map[string]string{}
		indexNodeModules(filepath.Join(s.root, "node_modules"), s.node, 0)
	}
	if dir, ok := s.node[name+"@"+version]; ok {
		return Located{Dir: dir, ImportPath: name, Version: version}, nil
	}
	return Located{}, noSource("%s@%s is not installed under %s", name, version, filepath.Join(s.root, "node_modules"))
}

// indexNodeModules records every package under a node_modules directory by the name and version
// its package.json states, descending into nested node_modules and the pnpm virtual store.
func indexNodeModules(dir string, index map[string]string, depth int) {
	const maxDepth = 8
	entries, err := os.ReadDir(dir)
	if err != nil || depth > maxDepth {
		return
	}
	for _, e := range entries {
		name := e.Name()
		path := filepath.Join(dir, name)
		switch {
		case name == ".pnpm":
			store, _ := os.ReadDir(path)
			for _, pkg := range store {
				indexNodeModules(filepath.Join(path, pkg.Name(), "node_modules"), index, depth+1)
			}
		case strings.HasPrefix(name, "."):
		case strings.HasPrefix(name, "@"):
			scoped, _ := os.ReadDir(path)
			for _, pkg := range scoped {
				indexNodePackage(filepath.Join(path, pkg.Name()), index, depth)
			}
		default:
			indexNodePackage(path, index, depth)
		}
	}
}

func indexNodePackage(dir string, index map[string]string, depth int) {
	// A symlink is a pnpm link to the virtual store, which is indexed on its own.
	if info, err := os.Lstat(dir); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return
	}
	raw, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err == nil {
		var pkg struct{ Name, Version string }
		if json.Unmarshal(raw, &pkg) == nil && pkg.Name != "" && pkg.Version != "" {
			key := pkg.Name + "@" + pkg.Version
			if _, seen := index[key]; !seen {
				index[key] = dir
			}
		}
	}
	indexNodeModules(filepath.Join(dir, "node_modules"), index, depth+1)
}

// ---- Go

func (s *Sources) locateGo(ctx context.Context, module, version string) (Located, error) {
	if !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	if dir, path := s.vendoredGoModule(module, version); dir != "" {
		return Located{Dir: dir, ImportPath: path, Version: version}, nil
	}
	cache := s.opts.GoModCache
	if cache == "" {
		cache = goModCache(ctx)
	}
	if cache == "" {
		return Located{}, noSource("no Go module cache (go env GOMODCACHE is empty)")
	}
	if dir, path := findGoModule(cache, module, version); dir != "" {
		return Located{Dir: dir, ImportPath: path, Version: version}, nil
	}
	return Located{}, noSource("%s@%s is not in the module cache %s", module, version, cache)
}

// findGoModule returns the module cache directory of module at version, and the module path as
// the cache spells it. A purl lower-cases a Go module path, so the directories are matched
// without regard to case.
func findGoModule(cache, module, version string) (dir, path string) {
	dir = cache
	var spelled []string
	segments := strings.Split(module, "/")
	for i, segment := range segments {
		want := segment
		if i == len(segments)-1 {
			want += "@" + version
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return "", ""
		}
		found := ""
		for _, e := range entries {
			if e.IsDir() && strings.EqualFold(unescapeGoPath(e.Name()), want) {
				found = e.Name()
				break
			}
		}
		if found == "" {
			return "", ""
		}
		dir = filepath.Join(dir, found)
		spelled = append(spelled, strings.TrimSuffix(unescapeGoPath(found), "@"+version))
	}
	return dir, strings.Join(spelled, "/")
}

// vendoredGoModule is the module's directory under vendor/, and its path as modules.txt spells
// it, when vendor/modules.txt lists it at this version.
func (s *Sources) vendoredGoModule(module, version string) (dir, path string) {
	raw, err := os.ReadFile(filepath.Join(s.root, "vendor", "modules.txt"))
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "#" || fields[2] != version || !strings.EqualFold(fields[1], module) {
			continue
		}
		dir := filepath.Join(s.root, "vendor", filepath.FromSlash(fields[1]))
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return dir, fields[1]
		}
	}
	return "", ""
}

func goModCache(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "env", "GOMODCACHE") // #nosec G204 -- fixed command
	// Outside any module and with the installed toolchain: a go.mod asking for a newer Go would
	// otherwise make the go command download that toolchain just to print a path.
	cmd.Dir = os.TempDir()
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// unescapeGoPath undoes the module cache's case encoding: "!" and a lower-case letter is the
// upper-case letter.
func unescapeGoPath(path string) string {
	var b strings.Builder
	upper := false
	for _, r := range path {
		switch {
		case r == '!' && !upper:
			upper = true
			continue
		case upper && r >= 'a' && r <= 'z':
			r -= 'a' - 'A'
		}
		upper = false
		b.WriteRune(r)
	}
	return b.String()
}

// ---- Python

// pythonDist is an installed distribution: the Python files its RECORD lists.
type pythonDist struct {
	name, version, dir string
	files              []string
}

func (s *Sources) locatePython(name, version string) (Located, error) {
	if s.python == nil {
		s.python = map[string][]pythonDist{}
		for _, root := range s.pythonRoots() {
			for _, site := range sitePackages(root) {
				for _, d := range installedDists(site) {
					s.python[d.name] = append(s.python[d.name], d)
				}
			}
		}
	}
	for _, d := range s.python[name] {
		if appreach.PyPIVersionsEqual(d.version, version) {
			if len(d.files) == 0 {
				return Located{}, noSource("the installed %s %s lists no Python source in its RECORD", name, version)
			}
			return Located{Dir: d.dir, DistributionName: d.name, Version: d.version, IncludeFiles: d.files}, nil
		}
	}
	return Located{}, noSource("%s %s is not installed in the project's virtual environment or --python-packages", name, version)
}

func (s *Sources) pythonRoots() []string {
	venv := s.opts.VirtualEnv
	if venv == "" {
		venv = os.Getenv("VIRTUAL_ENV")
	}
	roots := []string{filepath.Join(s.root, ".venv"), filepath.Join(s.root, "venv")}
	if venv != "" {
		roots = append(roots, venv)
	}
	return append(roots, s.opts.PythonDirs...)
}

// sitePackages returns the site-packages directories of root, which is itself one when it holds
// distributions, else a virtual environment.
func sitePackages(root string) []string {
	if matches, _ := filepath.Glob(filepath.Join(root, "*.dist-info")); len(matches) > 0 {
		return []string{root}
	}
	var out []string
	for _, pattern := range []string{"lib/python*/site-packages", "lib64/python*/site-packages", "Lib/site-packages"} {
		matches, _ := filepath.Glob(filepath.Join(root, filepath.FromSlash(pattern)))
		out = append(out, matches...)
	}
	return out
}

// installedDists reads the distributions of a site-packages directory: the name and version in
// each <name>-<version>.dist-info directory, and the .py and .pyi files its RECORD lists.
func installedDists(site string) []pythonDist {
	infos, _ := filepath.Glob(filepath.Join(site, "*.dist-info"))
	slices.Sort(infos)
	var out []pythonDist
	for _, info := range infos {
		base := strings.TrimSuffix(filepath.Base(info), ".dist-info")
		name, version, ok := strings.Cut(base, "-")
		if !ok {
			continue
		}
		d := pythonDist{name: pkgpurl.PyPIName(name), version: version, dir: site}
		d.files = recordSources(site, filepath.Join(info, "RECORD"))
		out = append(out, d)
	}
	return out
}

func recordSources(site, record string) []string {
	f, err := os.Open(record) // #nosec G304 -- a RECORD of an installed distribution
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	var files []string
	for {
		row, err := r.Read()
		if err != nil {
			break
		}
		if len(row) == 0 {
			continue
		}
		rel := filepath.FromSlash(row[0])
		if (!strings.HasSuffix(rel, ".py") && !strings.HasSuffix(rel, ".pyi")) || filepath.IsAbs(rel) || strings.HasPrefix(rel, "..") {
			continue
		}
		path := filepath.Join(site, rel)
		if _, err := os.Stat(path); err == nil {
			files = append(files, path)
		}
	}
	return files
}

// ---- Rust

func (s *Sources) locateCargo(crate, version string) (Located, error) {
	home := s.opts.CargoHome
	if home == "" {
		home = os.Getenv("CARGO_HOME")
	}
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = filepath.Join(h, ".cargo")
		}
	}
	dirs, _ := filepath.Glob(filepath.Join(home, "registry", "src", "*", crate+"-"+version))
	vendor := filepath.Join(s.root, "vendor")
	dirs = append(dirs, filepath.Join(vendor, crate+"-"+version))
	if cargoVersion(filepath.Join(vendor, crate)) == version {
		dirs = append(dirs, filepath.Join(vendor, crate))
	}
	for _, dir := range dirs {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return Located{Dir: dir, ImportPath: crate, Version: version}, nil
		}
	}
	return Located{}, noSource("%s %s is not in %s or the project's vendor/ (run cargo fetch or cargo vendor)", crate, version, filepath.Join(home, "registry", "src"))
}

func cargoVersion(dir string) string {
	raw, err := os.ReadFile(filepath.Join(dir, "Cargo.toml")) // #nosec G304 -- a vendored crate
	if err != nil {
		return ""
	}
	var manifest struct{ Package struct{ Version string } }
	if toml.Unmarshal(raw, &manifest) != nil {
		return ""
	}
	return manifest.Package.Version
}

// ---- Maven

func (s *Sources) locateMaven(coordinate, version string) (Located, error) {
	group, artifact, ok := strings.Cut(coordinate, ":")
	if !ok || group == "" {
		return Located{}, noSource("%s is not a group:artifact coordinate", coordinate)
	}
	repo := s.opts.M2Repo
	if repo == "" {
		if h, err := os.UserHomeDir(); err == nil {
			repo = filepath.Join(h, ".m2", "repository")
		}
	}
	base := filepath.Join(repo, filepath.FromSlash(strings.ReplaceAll(group, ".", "/")), artifact, version)
	sources := filepath.Join(base, artifact+"-"+version+"-sources.jar")
	if _, err := os.Stat(sources); err != nil {
		return Located{}, noSource("%s@%s has no -sources.jar in %s", coordinate, version, base)
	}
	if s.tmp == "" {
		tmp, err := os.MkdirTemp("", "scanoss-vulnreach-")
		if err != nil {
			return Located{}, err
		}
		s.tmp = tmp
	}
	dir := filepath.Join(s.tmp, group+"_"+artifact+"@"+version)
	if err := extractJavaSources(sources, dir); err != nil {
		return Located{}, noSource("%s: %v", filepath.Base(sources), err)
	}
	jar := filepath.Join(base, artifact+"-"+version+".jar")
	if _, err := os.Stat(jar); err != nil {
		jar = ""
	}
	return Located{Dir: dir, ImportPath: coordinate, Version: version, Jar: jar}, nil
}

// maxExtracted bounds the Java source a sources jar may unpack to.
const maxExtracted = 256 << 20

// extractJavaSources unpacks the .java files of a sources jar into dir.
func extractJavaSources(jar, dir string) error {
	zr, err := zip.OpenReader(jar)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	var total int64
	count := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(f.Name, ".java") {
			continue
		}
		name := filepath.FromSlash(f.Name)
		if strings.Contains(f.Name, "..") || !filepath.IsLocal(name) {
			continue // a path that would leave dir (zip slip)
		}
		dest := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- dest is under dir
		if err != nil {
			_ = rc.Close()
			return err
		}
		n, err := io.Copy(out, io.LimitReader(rc, maxExtracted-total+1))
		_ = rc.Close()
		_ = out.Close()
		if err != nil {
			return err
		}
		if total += n; total > maxExtracted {
			return errors.New("sources jar is too large")
		}
		count++
	}
	if count == 0 {
		return errors.New("no Java source in the jar")
	}
	return nil
}

// ---- RubyGems

func (s *Sources) locateGem(name, version string) (Located, error) {
	exact := name + "-" + version
	prefix := exact + "-"
	for _, dir := range s.gemDirs() {
		cand := filepath.Join(dir, exact)
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			return Located{Dir: cand, Version: version}, nil
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), prefix) {
				return Located{Dir: filepath.Join(dir, e.Name()), Version: version}, nil
			}
		}
	}
	return Located{}, noSource("%s %s is not installed under vendor/bundle, $GEM_HOME, $GEM_PATH or ~/.gem", name, version)
}

func (s *Sources) gemDirs() []string {
	var dirs []string
	addRoot := func(root string) {
		if root == "" {
			return
		}
		// Accept a gems/ directory directly, a gem home (root/gems), or a bundler tree (root/ruby/*/gems).
		dirs = append(dirs, root, filepath.Join(root, "gems"))
		if matches, _ := filepath.Glob(filepath.Join(root, "ruby", "*", "gems")); len(matches) > 0 {
			slices.Sort(matches)
			dirs = append(dirs, matches...)
		}
	}
	for _, d := range s.opts.GemDirs {
		addRoot(d)
	}
	addRoot(filepath.Join(s.root, "vendor", "bundle"))
	addRoot(filepath.Join(s.root, ".bundle"))
	addRoot(os.Getenv("GEM_HOME"))
	for _, p := range filepath.SplitList(os.Getenv("GEM_PATH")) {
		addRoot(p)
	}
	if h, err := os.UserHomeDir(); err == nil {
		addRoot(filepath.Join(h, ".gem"))
		addRoot(filepath.Join(h, ".local", "share", "gem"))
	}
	return dirs
}

// ---- NuGet (C#)

func (s *Sources) locateNuGet(name, version string) (Located, error) {
	roots := append([]string{}, s.opts.NuGetDirs...)
	for _, p := range filepath.SplitList(os.Getenv("NUGET_SOURCES")) {
		if p != "" {
			roots = append(roots, p)
		}
	}
	wantAt := name + "@" + version
	wantDash := name + "-" + version
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			en := e.Name()
			if strings.EqualFold(en, wantAt) || strings.EqualFold(en, wantDash) {
				return Located{Dir: filepath.Join(root, en), Version: version}, nil
			}
			if strings.EqualFold(en, name) {
				sub := filepath.Join(root, en, version)
				if info, err := os.Stat(sub); err == nil && info.IsDir() {
					return Located{Dir: sub, Version: version}, nil
				}
			}
		}
	}
	return Located{}, noSource("%s %s has no C# source directory in $NUGET_SOURCES (use --offline=false to query mined graphs)", name, version)
}
