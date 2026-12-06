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

// Package vulnreach decides, for each advisory that affects a dependency of a project, whether
// the project reaches the vulnerable code. It resolves the dependency closure, picks the
// advisory cards that apply to its versions, builds call graphs from the project and the
// dependency sources found on this machine, and runs reach's vulnreach engine over them. It is
// the offline mode: nothing is downloaded or run, and a dependency whose source is not here is
// reported unknown, never unreachable.
package vulnreach

import (
	"cmp"
	"slices"
	"strings"

	"github.com/scanoss/reach/appreach"

	"github.com/scanoss/scanoss.go/pkg/sbom"
)

// Reasons a dependency of the closure is left out of the analysis. A dependency with a card
// that is left out is reported unknown with this reason, so it never reads as clean.
const (
	// SkipUnpinned: the project declares a version range or no version, and no lockfile pins it.
	SkipUnpinned = "unpinned_version"
	// SkipVersionConflict: the closure holds the package at another version too, and the
	// analysis takes one version per package.
	SkipVersionConflict = "version_conflict"
)

// Skipped is a dependency the analysis could not pin to one version.
type Skipped struct {
	Purl    string `json:"purl"`
	Version string `json:"version,omitempty"`
	Reason  string `json:"reason"`
}

// Closure is the pinned dependency closure of a project.
type Closure struct {
	// Dependencies are the pinned members, one version per package, sorted by purl.
	Dependencies []appreach.Dependency
	// Skipped are the members that could not be pinned.
	Skipped []Skipped
}

// ClosureOf reads the pinned closure from a resolved inventory (see depsource.Inventory). Direct
// marks what a manifest declares; Requires carries the edges of a lockfile root, so a project
// with only flat manifests has direct dependencies and no edges. Dev dependencies and the
// project's own packages are not in the inventory's closure and are left out.
func ClosureOf(inv sbom.Inventory) Closure {
	byRef := map[string]string{}
	type entry struct {
		purl, version string
		direct        bool
	}
	var entries []entry
	for _, c := range inv.Components {
		if c.Local {
			continue
		}
		purl := canonicalPurl(c.Purl)
		byRef[c.Ref()] = purl
		direct := false
		for _, ev := range c.Evidence {
			direct = direct || ev.MatchType == "declared"
		}
		entries = append(entries, entry{purl, closureVersion(purl, c.Version), direct})
	}
	requires := map[string][]string{}
	for _, root := range inv.Dependencies {
		for _, e := range root.Edges {
			from, to := byRef[e.From], byRef[e.To]
			if from == "" || to == "" || from == to || slices.Contains(requires[from], to) {
				continue
			}
			requires[from] = append(requires[from], to)
		}
	}
	slices.SortFunc(entries, func(a, b entry) int {
		return cmp.Or(cmp.Compare(a.purl, b.purl), -boolCmp(a.direct, b.direct), cmp.Compare(a.version, b.version))
	})

	var out Closure
	pinnedPurls := map[string]bool{}
	for _, e := range entries {
		if isPinned(e.version) {
			pinnedPurls[e.purl] = true
		}
	}
	taken := map[string]int{}
	for _, e := range entries {
		switch {
		case !isPinned(e.version):
			// A range beside the pin a lockfile gave the same package is covered by the pin.
			if !pinnedPurls[e.purl] {
				out.Skipped = append(out.Skipped, Skipped{Purl: e.purl, Version: e.version, Reason: SkipUnpinned})
			}
		case taken[e.purl] > 0:
			i := slices.IndexFunc(out.Dependencies, func(d appreach.Dependency) bool { return d.Purl == e.purl })
			if out.Dependencies[i].Version != e.version {
				out.Skipped = append(out.Skipped, Skipped{Purl: e.purl, Version: e.version, Reason: SkipVersionConflict})
			}
			out.Dependencies[i].Direct = out.Dependencies[i].Direct || e.direct
		default:
			taken[e.purl]++
			out.Dependencies = append(out.Dependencies, appreach.Dependency{Purl: e.purl, Version: e.version, Direct: e.direct, Requires: requires[e.purl]})
		}
	}
	return out
}

func boolCmp(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// canonicalPurl is the versionless purl the analysis keys a package by.
func canonicalPurl(purl string) string {
	if p, err := appreach.ParsePurl(purl); err == nil {
		p.Version = ""
		return p.String()
	}
	return purl
}

// goStdlibPurl is the Go standard library, which the go toolchain resolution declares at its Go
// version spelled "go1.26.11"; advisories (OSV) spell it "1.26.11".
const goStdlibPurl = "pkg:golang/stdlib"

// closureVersion is the version the analysis matches cards against.
func closureVersion(purl, version string) string {
	version = strings.TrimSpace(version)
	if purl == goStdlibPurl {
		version = strings.TrimPrefix(version, "go")
	}
	return version
}

// isPinned reports whether v names one version: it starts with a digit, or a v and a digit, and
// holds no range operator, wildcard or placeholder.
func isPinned(v string) bool {
	v = strings.TrimPrefix(v, "v")
	if v == "" || v[0] < '0' || v[0] > '9' {
		return false
	}
	return !strings.ContainsAny(v, "^~<>=!*|,[]() ${}")
}
