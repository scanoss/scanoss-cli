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
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/scanoss/reach/appreach"
	pkgpurl "github.com/scanoss/reach/purl"
)

// CompleteFromInstalled adds to closure what the project's installed environment holds beyond
// its manifests. A Python project resolved from flat manifests (requirements.txt: direct
// distributions, no edges) gains every distribution of its virtual environment that the direct
// ones require, transitively by Requires-Dist, at its installed version; a direct requirement
// pinned by no manifest takes its installed version. A closure a lockfile resolved is returned
// as is. Reading the environment downloads and runs nothing.
func CompleteFromInstalled(root string, closure Closure, opts SourceOptions) Closure {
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
