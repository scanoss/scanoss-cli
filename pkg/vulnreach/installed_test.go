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
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/scanoss/reach/appreach"
)

func putDist(t *testing.T, site, dir, metadata string) {
	t.Helper()
	put(t, filepath.Join(site, dir, "METADATA"), metadata)
	put(t, filepath.Join(site, dir, "RECORD"), "")
}

// A requirements.txt lists the direct distributions only. The project's virtual environment
// holds what they require: the closure gains every installed distribution their Requires-Dist
// reaches, at its installed version, and a direct range is pinned to the installed version.
// Distributions nothing requires (a dev tool) stay out.
func TestCompleteFromInstalledPython(t *testing.T) {
	root := t.TempDir()
	site := filepath.Join(root, ".venv", "lib", "python3.12", "site-packages")
	putDist(t, site, "requests-2.30.0.dist-info", "Metadata-Version: 2.1\nName: requests\nVersion: 2.30.0\n"+
		"Requires-Dist: charset-normalizer (<4,>=2)\nRequires-Dist: idna<4,>=2.5\n"+
		"Requires-Dist: urllib3[brotli]<3,>=1.21.1\nRequires-Dist: PySocks!=1.5.7,>=1.5.6 ; extra == 'socks'\n\nbody\nRequires-Dist: ignored\n")
	putDist(t, site, "charset_normalizer-3.1.0.dist-info", "Name: charset-normalizer\nVersion: 3.1.0\n")
	putDist(t, site, "idna-3.4.dist-info", "Name: idna\nVersion: 3.4\n")
	putDist(t, site, "urllib3-2.0.2.dist-info", "Name: urllib3\nVersion: 2.0.2\n")
	putDist(t, site, "PyYAML-5.3.1.dist-info", "Name: PyYAML\nVersion: 5.3.1\n")
	putDist(t, site, "black-23.1.0.dist-info", "Name: black\nVersion: 23.1.0\nRequires-Dist: click\n")
	putDist(t, site, "click-8.1.3.dist-info", "Name: click\nVersion: 8.1.3\n")

	in := Closure{
		Dependencies: []appreach.Dependency{{Purl: "pkg:pypi/requests", Version: "2.30.0", Direct: true}},
		Skipped:      []Skipped{{Purl: "pkg:pypi/pyyaml", Version: ">=5", Reason: SkipUnpinned}},
	}
	got := CompleteFromInstalled(root, in, SourceOptions{})
	want := []appreach.Dependency{
		{Purl: "pkg:pypi/charset-normalizer", Version: "3.1.0"},
		{Purl: "pkg:pypi/idna", Version: "3.4"},
		{Purl: "pkg:pypi/pyyaml", Version: "5.3.1", Direct: true},
		{Purl: "pkg:pypi/requests", Version: "2.30.0", Direct: true, Requires: []string{"pkg:pypi/charset-normalizer", "pkg:pypi/idna", "pkg:pypi/urllib3"}},
		{Purl: "pkg:pypi/urllib3", Version: "2.0.2"},
	}
	if !reflect.DeepEqual(got.Dependencies, want) {
		t.Errorf("dependencies =\n%+v\nwant\n%+v", got.Dependencies, want)
	}
	if len(got.Skipped) != 0 {
		t.Errorf("skipped = %+v", got.Skipped)
	}
}

// A lockfile already resolved the Python closure (it carries edges or transitive members): the
// environment is not consulted.
func TestCompleteFromInstalledKeepsALockfileClosure(t *testing.T) {
	root := t.TempDir()
	site := filepath.Join(root, ".venv", "lib", "python3.12", "site-packages")
	putDist(t, site, "requests-2.30.0.dist-info", "Name: requests\nVersion: 2.30.0\nRequires-Dist: idna\n")
	putDist(t, site, "idna-3.4.dist-info", "Name: idna\nVersion: 3.4\n")
	in := Closure{Dependencies: []appreach.Dependency{
		{Purl: "pkg:pypi/requests", Version: "2.30.0", Direct: true, Requires: []string{"pkg:pypi/idna"}},
		{Purl: "pkg:pypi/idna", Version: "3.3"},
	}}
	if got := CompleteFromInstalled(root, in, SourceOptions{}); !reflect.DeepEqual(got, in) {
		t.Errorf("closure = %+v, want it unchanged", got)
	}
}

// A package.json without a lockfile declares ranges. npm (7 and later) records what it installed
// in node_modules/.package-lock.json: the closure takes it from there, with its edges, without
// the dev dependencies, and the declared ranges are resolved.
func TestCompleteFromInstalledNode(t *testing.T) {
	root := t.TempDir()
	put(t, filepath.Join(root, "package.json"), `{"name":"app","dependencies":{"express":"^4.18.0"},"devDependencies":{"jest":"^29.0.0"}}`)
	put(t, filepath.Join(root, "node_modules", ".package-lock.json"), `{"name":"app","lockfileVersion":3,"requires":true,"packages":{
		"node_modules/express":{"version":"4.19.2","dependencies":{"body-parser":"1.20.2"}},
		"node_modules/body-parser":{"version":"1.20.2"},
		"node_modules/jest":{"version":"29.7.0","dev":true}}}`)
	in := Closure{Skipped: []Skipped{
		{Purl: "pkg:npm/express", Version: "^4.18.0", Reason: SkipUnpinned},
	}}
	got := CompleteFromInstalled(root, in, SourceOptions{})
	want := []appreach.Dependency{
		{Purl: "pkg:npm/body-parser", Version: "1.20.2"},
		{Purl: "pkg:npm/express", Version: "4.19.2", Direct: true, Requires: []string{"pkg:npm/body-parser"}},
	}
	if !reflect.DeepEqual(got.Dependencies, want) {
		t.Errorf("dependencies =\n%+v\nwant\n%+v", got.Dependencies, want)
	}
	if len(got.Skipped) != 0 {
		t.Errorf("skipped = %+v", got.Skipped)
	}
}

// A package node_modules holds at two versions keeps its nested copy listed as a
// version_conflict from the install record, so its advisories read unknown instead of vanishing.
func TestCompleteFromInstalledNodeKeepsNestedCopies(t *testing.T) {
	root := t.TempDir()
	put(t, filepath.Join(root, "package.json"), `{"name":"app","dependencies":{"express":"^4.12.0","body-parser":"^1.9.0"}}`)
	put(t, filepath.Join(root, "node_modules", ".package-lock.json"), `{"name":"app","lockfileVersion":3,"requires":true,"packages":{
		"node_modules/express":{"version":"4.12.4","dependencies":{"qs":"2.4.2"}},
		"node_modules/express/node_modules/qs":{"version":"2.4.2"},
		"node_modules/body-parser":{"version":"1.9.0","dependencies":{"qs":"2.2.4"}},
		"node_modules/qs":{"version":"2.2.4"}}}`)
	in := Closure{Skipped: []Skipped{
		{Purl: "pkg:npm/body-parser", Version: "^1.9.0", Reason: SkipUnpinned},
		{Purl: "pkg:npm/express", Version: "^4.12.0", Reason: SkipUnpinned},
	}}
	got := CompleteFromInstalled(root, in, SourceOptions{})
	if !slices.ContainsFunc(got.Dependencies, func(d appreach.Dependency) bool { return d.Purl == "pkg:npm/qs" && d.Version == "2.2.4" }) {
		t.Errorf("dependencies = %+v, want the hoisted qs 2.2.4", got.Dependencies)
	}
	if got.npmCopies[npmHop{"pkg:npm/express@4.12.4", "pkg:npm/qs@2.2.4"}] != "2.4.2" {
		t.Errorf("missing hidden-lock evidence: %v", got.npmCopies)
	}
	want := []Skipped{{Purl: "pkg:npm/qs", Version: "2.4.2", Reason: SkipVersionConflict, Manifest: "node_modules/.package-lock.json"}}
	if !reflect.DeepEqual(got.Skipped, want) {
		t.Errorf("skipped = %+v\nwant %+v", got.Skipped, want)
	}
}
