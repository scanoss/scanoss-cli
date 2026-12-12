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
	"maps"
	"slices"
	"strings"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/vulnreach/affected"

	"github.com/scanoss/scanoss.go/pkg/sbom"
)

// Reasons a dependency of the closure is left out of the analysis. A dependency with a card
// that is left out is reported unknown with this reason, so it never reads as clean.
const (
	// SkipUnpinned: the project declares a version range or no version, and no lockfile pins it.
	SkipUnpinned = "unpinned_version"
	// SkipVersionConflict: the project installs the package at another version too (a nested
	// npm or Cargo copy, another manifest of the repository), and the analysis takes one version
	// per package. Manifest names where the version left out comes from.
	SkipVersionConflict = "version_conflict"
)

// Skipped is a dependency the analysis could not pin to one version.
type Skipped struct {
	Purl    string `json:"purl"`
	Version string `json:"version,omitempty"`
	Reason  string `json:"reason"`
	// Manifest is the manifest the skipped version comes from, when one is known.
	Manifest string `json:"manifest,omitempty"`
}

// Closure is the pinned dependency closure of a project.
type Closure struct {
	// Dependencies are the pinned members, one version per package, sorted by purl.
	Dependencies []appreach.Dependency
	// Skipped are the members that could not be pinned.
	Skipped []Skipped
	// npmCopies retains exact caller bindings that the versionless Requires edges lose.
	npmCopies map[npmHop]string
}

// ClosureOf reads the pinned closure from a resolved inventory (see depsource.Inventory). Direct
// marks what a manifest declares; Requires carries the edges of a lockfile root, so a project
// with only flat manifests has direct dependencies and no edges. Dev dependencies and the
// project's own packages are not in the inventory's closure and are left out.
//
// The analysis takes one version per package, the one the project builds or installs:
//   - Within one manifest, a Go module is at the highest version its graph holds, the one
//     minimal version selection builds (go list -m all); the lower ones are not built at all
//     and are dropped. Elsewhere (npm and Cargo install several copies) the version the
//     manifest declares wins, then the copy its own code loads by name (npm's hoisted copy),
//     then the copy most packages depend on, then the highest; every other copy is a
//     version_conflict, analyzed by no one until reach keys a closure by copy.
//   - Across manifests, the version of the manifest the project installs wins: the one nearest
//     the project root, and at the same depth one a lockfile resolved before a flat one (an
//     example's poetry.lock in a subfolder does not outrank the root's requirements.txt). A different version
//     from another manifest (a lab's requirements.txt beside the project's) is a
//     version_conflict naming that manifest, never merged in.
//
// Versions are ordered by their ecosystem (semver, PEP 440, Maven), never as strings.
func ClosureOf(inv sbom.Inventory) Closure {
	byRef, refVersion := map[string]string{}, map[string]string{}
	var cands []candidate
	unpinned := map[string][]candidate{}
	for _, c := range inv.Components {
		if c.Local {
			continue
		}
		purl := canonicalPurl(c.Purl)
		byRef[c.Ref()] = purl
		version := closureVersion(purl, c.Version)
		refVersion[c.Ref()] = version
		evidence := c.Evidence
		if len(evidence) == 0 {
			evidence = []sbom.FileEvidence{{}}
		}
		for _, ev := range evidence {
			cand := candidate{purl: purl, version: version, manifest: ev.Path, direct: ev.MatchType == "declared"}
			if isPinned(version) {
				cands = append(cands, cand)
			} else {
				unpinned[purl] = append(unpinned[purl], cand)
			}
		}
	}
	requires := map[string][]string{}
	dependents := map[[3]string]int{}
	hoisted := map[[3]string]bool{}
	for _, root := range inv.Dependencies {
		for _, ref := range root.Hoisted {
			hoisted[[3]string{root.Manifest, byRef[ref], refVersion[ref]}] = true
		}
		for _, e := range root.Edges {
			from, to := byRef[e.From], byRef[e.To]
			if from == "" || to == "" || from == to {
				continue
			}
			dependents[[3]string{root.Manifest, to, refVersion[e.To]}]++
			if !slices.Contains(requires[from], to) {
				requires[from] = append(requires[from], to)
			}
		}
	}
	rank := manifestRanks(inv.Dependencies)

	byPurl := map[string][]candidate{}
	for _, c := range cands {
		byPurl[c.purl] = append(byPurl[c.purl], c)
	}
	var out Closure
	for _, purl := range slices.Sorted(maps.Keys(byPurl)) {
		dep, skipped := pickVersion(purl, byPurl[purl], rank, func(m, version string) (bool, int) {
			k := [3]string{m, purl, version}
			return hoisted[k], dependents[k]
		})
		dep.Requires = requires[purl]
		out.Dependencies = append(out.Dependencies, dep)
		out.Skipped = append(out.Skipped, skipped...)
	}
	for _, purl := range slices.Sorted(maps.Keys(unpinned)) {
		// A range beside the pin a lockfile gave the same package is covered by the pin.
		if _, pinned := byPurl[purl]; pinned {
			continue
		}
		seen := map[string]bool{}
		for _, c := range unpinned[purl] {
			if !seen[c.version] {
				seen[c.version] = true
				out.Skipped = append(out.Skipped, Skipped{Purl: purl, Version: c.version, Reason: SkipUnpinned})
			}
		}
	}
	slices.SortFunc(out.Skipped, func(a, b Skipped) int {
		return cmp.Or(cmp.Compare(a.Purl, b.Purl), compareVersions(a.Purl, a.Version, b.Version), cmp.Compare(a.Manifest, b.Manifest))
	})
	out.npmCopies = npmCopyConflicts(inv.Dependencies, out.Dependencies, byRef, refVersion)
	return out
}

// npmHop names two adjacent components as the engine records them (purl@version).
type npmHop struct{ from, to string }

// npmCopyConflicts keeps only edges where the caller loads a different copy from
// the one analyzed. A frame cannot distinguish two installations of the same caller
// version, so conflicting bindings or multiple npm roots cannot prove a mismatch.
func npmCopyConflicts(roots []sbom.DependencyRoot, deps []appreach.Dependency, names, versions map[string]string) map[npmHop]string {
	var lock *sbom.DependencyRoot
	for i, root := range roots {
		if root.Ecosystem != "npm" {
			continue
		}
		if lock != nil || root.Status != sbom.GraphComplete || root.Lockfile == "" {
			return nil
		}
		lock = &roots[i]
	}
	if lock == nil {
		return nil
	}
	selected := make(map[string]string)
	for _, dep := range deps {
		if isNpm(dep.Purl) {
			selected[dep.Purl] = dep.Version
		}
	}
	bindings := make(map[npmHop]string)
	for _, edge := range lock.Edges {
		from, to := names[edge.From], names[edge.To]
		if from == to || selected[from] == "" || versions[edge.From] != selected[from] || selected[to] == "" {
			continue
		}
		hop := npmHop{from + "@" + selected[from], to + "@" + selected[to]}
		expected := versions[edge.To]
		// Keep the empty marker through the entire lock: a later edge may
		// repeat one of two versions already seen for this caller.
		if old, seen := bindings[hop]; expected == selected[to] || (seen && old != expected) {
			expected = ""
		}
		bindings[hop] = expected
	}
	for hop, version := range bindings {
		if !isPinned(version) {
			delete(bindings, hop)
		}
	}
	return bindings
}

// candidate is one version of a package as one manifest holds it.
type candidate struct {
	purl, version, manifest string
	direct                  bool
}

// pickVersion takes the version of purl the analysis runs against and lists the other
// versions the project installs as version_conflict. See ClosureOf for the rule.
//
// loads reports, for a version in a manifest, whether the manifest's own code loads that copy
// by name (npm's hoisted copy) and how many packages of the manifest depend on it.
func pickVersion(purl string, cands []candidate, rank map[string]int, loads func(manifest, version string) (hoisted bool, dependents int)) (appreach.Dependency, []Skipped) {
	byManifest := map[string][]candidate{}
	for _, c := range cands {
		byManifest[c.manifest] = append(byManifest[c.manifest], c)
	}
	manifests := slices.SortedFunc(maps.Keys(byManifest), func(a, b string) int {
		return cmp.Or(cmp.Compare(strings.Count(a, "/"), strings.Count(b, "/")), cmp.Compare(rank[a], rank[b]), cmp.Compare(a, b))
	})
	type pick struct{ version, manifest string }
	var picks []pick
	var conflicts []pick
	for _, m := range manifests {
		in := byManifest[m]
		best := slices.MaxFunc(in, func(a, b candidate) int {
			if purlType(purl) != "golang" {
				if c := boolCmp(a.direct, b.direct); c != 0 {
					return c
				}
				ha, da := loads(m, a.version)
				hb, db := loads(m, b.version)
				if c := cmp.Or(boolCmp(ha, hb), cmp.Compare(da, db)); c != 0 {
					return c
				}
			}
			return compareVersions(purl, a.version, b.version)
		})
		picks = append(picks, pick{best.version, m})
		if purlType(purl) == "golang" {
			continue // minimal version selection builds the highest version only
		}
		for _, c := range in {
			if c.version != best.version {
				conflicts = append(conflicts, pick{c.version, m})
			}
		}
	}
	chosen := picks[0].version
	dep := appreach.Dependency{Purl: purl, Version: chosen}
	for _, c := range cands {
		dep.Direct = dep.Direct || (c.version == chosen && c.direct)
	}
	var skipped []Skipped
	seen := map[string]bool{chosen: true}
	for _, p := range append(picks[1:], conflicts...) {
		if seen[p.version] {
			continue
		}
		seen[p.version] = true
		skipped = append(skipped, Skipped{Purl: purl, Version: p.version, Reason: SkipVersionConflict, Manifest: p.manifest})
	}
	return dep, skipped
}

// manifestRanks orders the manifests at one depth that decide a version: one a lockfile (or the
// toolchain) resolved into a graph comes before one parsed flat.
func manifestRanks(roots []sbom.DependencyRoot) map[string]int {
	rank := map[string]int{}
	for _, r := range roots {
		if r.Status != sbom.GraphUnknown {
			rank[r.Manifest] = -1
		}
	}
	return rank
}

// compareVersions orders two versions of purl by its ecosystem's ordering, and as strings only
// when the ecosystem has none or cannot read one of them.
func compareVersions(purl, a, b string) int {
	if c, err := affected.Compare(ecosystemOf(purl), a, b); err == nil {
		return c
	}
	return cmp.Compare(a, b)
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
