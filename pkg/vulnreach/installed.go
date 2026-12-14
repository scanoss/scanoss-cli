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
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/scanoss/reach/appreach"
	pkgpurl "github.com/scanoss/reach/purl"

	"github.com/scanoss/scanoss.go/pkg/sbom/depsource"
)

// CompleteFromInstalled adds to closure what the project's installed environment holds beyond
// its manifests, for an ecosystem no lockfile resolved:
//   - Python, from flat manifests (requirements.txt: direct distributions, no edges): every
//     distribution of the virtual environment that the direct ones require, transitively by
//     Requires-Dist, at its installed version; a direct requirement pinned by no manifest takes
//     its installed version.
//   - npm, from package.json ranges: what node_modules/.package-lock.json, the record npm 7 and
//     later keep of an install, holds, with its edges and without dev dependencies.
//
// Reading the environment downloads and runs nothing.
func CompleteFromInstalled(root string, closure Closure, opts SourceOptions) Closure {
	return completeNode(root, completePython(root, closure, opts))
}

func completePython(root string, closure Closure, opts SourceOptions) Closure {
	if !flatPython(closure) {
		return closure
	}
	installed := installedPython(root, opts)
	if len(installed) == 0 {
		return closure
	}

	byPurl := map[string]int{}
	for i, d := range closure.Dependencies {
		byPurl[d.Purl] = i
	}
	// A direct requirement no manifest pins is pinned by what is installed.
	var skipped []Skipped
	for _, s := range closure.Skipped {
		name := pypiName(s.Purl)
		d, ok := installed[name]
		if name == "" || !ok || s.Reason != SkipUnpinned {
			skipped = append(skipped, s)
			continue
		}
		if _, dup := byPurl[s.Purl]; dup {
			continue
		}
		byPurl[s.Purl] = len(closure.Dependencies)
		closure.Dependencies = append(closure.Dependencies, appreach.Dependency{Purl: s.Purl, Version: d.version, Direct: true})
	}
	closure.Skipped = skipped

	var queue []string
	for _, d := range closure.Dependencies {
		if name := pypiName(d.Purl); name != "" {
			queue = append(queue, name)
		}
	}
	seen := map[string]bool{}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if seen[name] {
			continue
		}
		seen[name] = true
		dist, ok := installed[name]
		if !ok {
			continue
		}
		var requires []string
		for _, req := range dist.requires {
			if _, ok := installed[req]; !ok {
				continue // an optional extra, or a requirement for another platform
			}
			purl := "pkg:pypi/" + req
			requires = append(requires, purl)
			if _, ok := byPurl[purl]; !ok {
				byPurl[purl] = len(closure.Dependencies)
				closure.Dependencies = append(closure.Dependencies, appreach.Dependency{Purl: purl, Version: installed[req].version})
			}
			queue = append(queue, req)
		}
		if i, ok := byPurl["pkg:pypi/"+name]; ok && len(requires) > 0 {
			slices.Sort(requires)
			closure.Dependencies[i].Requires = slices.Compact(append(closure.Dependencies[i].Requires, requires...))
		}
	}
	slices.SortFunc(closure.Dependencies, func(a, b appreach.Dependency) int { return strings.Compare(a.Purl, b.Purl) })
	return closure
}

// flatPython reports whether the closure's Python members come from flat manifests only: some
// are there (or skipped as unpinned), all direct, none with edges.
func flatPython(c Closure) bool {
	found := false
	for _, d := range c.Dependencies {
		if pypiName(d.Purl) == "" {
			continue
		}
		if !d.Direct || len(d.Requires) > 0 {
			return false
		}
		found = true
	}
	for _, s := range c.Skipped {
		found = found || (pypiName(s.Purl) != "" && s.Reason == SkipUnpinned)
	}
	return found
}

// pypiName is the normalized distribution name of a pypi purl, "" for another type.
func pypiName(purl string) string {
	name, ok := strings.CutPrefix(purl, "pkg:pypi/")
	if !ok {
		return ""
	}
	return pkgpurl.PyPIName(name)
}

// installedDist is an installed distribution's version and the distributions it requires.
type installedDist struct {
	version  string
	requires []string
}

// installedPython reads the distributions of the environments the source locator searches, the
// first environment winning for a name installed in several.
func installedPython(root string, opts SourceOptions) map[string]installedDist {
	out := map[string]installedDist{}
	for _, env := range (&Sources{root: root, opts: opts}).pythonRoots() {
		for _, site := range sitePackages(env) {
			infos, _ := filepath.Glob(filepath.Join(site, "*.dist-info"))
			slices.Sort(infos)
			for _, info := range infos {
				base := strings.TrimSuffix(filepath.Base(info), ".dist-info")
				name, version, ok := strings.Cut(base, "-")
				if !ok {
					continue
				}
				name = pkgpurl.PyPIName(name)
				if _, dup := out[name]; dup {
					continue
				}
				out[name] = installedDist{version: version, requires: requiresDist(filepath.Join(info, "METADATA"))}
			}
		}
	}
	return out
}

// requiresDist reads the names a METADATA file's Requires-Dist headers name, normalized. The
// headers end at the first blank line, where the description starts.
func requiresDist(path string) []string {
	f, err := os.Open(path) // #nosec G304 -- METADATA of an installed distribution
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			break
		}
		value, ok := strings.CutPrefix(line, "Requires-Dist:")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		end := strings.IndexAny(value, " ;[(<>=!~")
		if end >= 0 {
			value = value[:end]
		}
		if value != "" {
			out = append(out, pkgpurl.PyPIName(value))
		}
	}
	return out
}

// completeNode replaces the npm members of a closure no npm lockfile resolved with what
// node_modules/.package-lock.json records. That file has no entry for the project itself, so
// the project's package.json supplies it, and the result is read as the package-lock.json it
// then is.
func completeNode(root string, closure Closure) Closure {
	if !flatNode(closure) {
		return closure
	}
	hidden, err := os.ReadFile(filepath.Join(root, "node_modules", ".package-lock.json")) // #nosec G304 -- inside the scanned project
	if err != nil {
		return closure
	}
	manifest, err := os.ReadFile(filepath.Join(root, "package.json")) // #nosec G304 -- inside the scanned project
	if err != nil {
		return closure
	}
	lock, ok := lockWithProject(hidden, manifest)
	if !ok {
		return closure
	}
	dir, err := os.MkdirTemp("", "scanoss-vulnreach-npm-")
	if err != nil {
		return closure
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if os.WriteFile(filepath.Join(dir, "package-lock.json"), lock, 0o600) != nil {
		return closure
	}
	inv, failed := depsource.Inventory(context.Background(), dir, []string{"package-lock.json"}, depsource.Options{})
	if len(failed) > 0 {
		return closure
	}
	installed := ClosureOf(inv)
	if len(installed.Dependencies) == 0 {
		return closure
	}
	out := Closure{npmCopies: installed.npmCopies}
	for _, d := range closure.Dependencies {
		if !isNpm(d.Purl) {
			out.Dependencies = append(out.Dependencies, d)
		}
	}
	resolved := map[string]bool{}
	for _, d := range installed.Dependencies {
		if isNpm(d.Purl) {
			out.Dependencies = append(out.Dependencies, d)
			resolved[d.Purl] = true
		}
	}
	for _, s := range closure.Skipped {
		if !resolved[s.Purl] {
			out.Skipped = append(out.Skipped, s)
		}
	}
	// The nested copies the install holds besides the analyzed one stay listed, so their
	// advisories read unknown rather than vanish.
	for _, s := range installed.Skipped {
		if isNpm(s.Purl) {
			s.Manifest = "node_modules/.package-lock.json"
			out.Skipped = append(out.Skipped, s)
		}
	}
	slices.SortFunc(out.Dependencies, func(a, b appreach.Dependency) int { return strings.Compare(a.Purl, b.Purl) })
	slices.SortFunc(out.Skipped, func(a, b Skipped) int {
		return cmp.Or(cmp.Compare(a.Purl, b.Purl), compareVersions(a.Purl, a.Version, b.Version), cmp.Compare(a.Manifest, b.Manifest))
	})
	return out
}

// flatNode reports whether the closure's npm members come from package.json alone: some are
// there or skipped as unpinned, and none has edges or is transitive.
func flatNode(c Closure) bool {
	found := false
	for _, d := range c.Dependencies {
		if !isNpm(d.Purl) {
			continue
		}
		if !d.Direct || len(d.Requires) > 0 {
			return false
		}
		found = true
	}
	for _, s := range c.Skipped {
		found = found || (isNpm(s.Purl) && s.Reason == SkipUnpinned)
	}
	return found
}

func isNpm(purl string) bool { return strings.HasPrefix(purl, "pkg:npm/") }

// lockWithProject adds the project's entry, "" in packages, to an npm hidden lockfile, built
// from the package.json's dependency declarations.
func lockWithProject(hidden, manifest []byte) ([]byte, bool) {
	var lock map[string]json.RawMessage
	var pkg map[string]json.RawMessage
	if json.Unmarshal(hidden, &lock) != nil || json.Unmarshal(manifest, &pkg) != nil {
		return nil, false
	}
	var packages map[string]json.RawMessage
	if json.Unmarshal(lock["packages"], &packages) != nil || packages == nil {
		return nil, false
	}
	project := map[string]json.RawMessage{}
	for _, field := range []string{"name", "version", "dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		if v, ok := pkg[field]; ok {
			project[field] = v
		}
	}
	entry, err := json.Marshal(project)
	if err != nil {
		return nil, false
	}
	packages[""] = entry
	if lock["packages"], err = json.Marshal(packages); err != nil {
		return nil, false
	}
	out, err := json.Marshal(lock)
	return out, err == nil
}
