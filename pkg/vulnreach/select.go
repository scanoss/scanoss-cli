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
	"cmp"
	"slices"
	"sort"

	"github.com/scanoss/reach/appreach"
	engine "github.com/scanoss/reach/vulnreach"
	"github.com/scanoss/reach/vulnreach/affected"
)

// Candidate is a dependency with at least one card that applies to its version.
type Candidate struct {
	Dependency appreach.Dependency
	// Cards whose affected ranges contain the version, and those the ranges could not decide
	// (a commit range, a version that does not parse); the engine analyzes both, and the second
	// can never end unreachable.
	InRange, Undecided []*engine.Card
}

// Select returns, in closure order, the dependencies that have a card whose purl is the
// dependency's and whose affected ranges contain, or cannot exclude, its version. A card for
// a version the dependency is not at is no candidate.
func Select(deps []appreach.Dependency, cards *engine.CardSet) []Candidate {
	if cards == nil {
		return nil
	}
	byPurl := map[string][]*engine.Card{}
	for _, c := range cards.Cards {
		byPurl[canonicalPurl(c.PURL)] = append(byPurl[canonicalPurl(c.PURL)], c)
	}
	var out []Candidate
	for _, dep := range deps {
		in, unknown, _ := engine.CardsAffecting(byPurl[dep.Purl], ecosystemOf(dep.Purl), dep.Version)
		if len(in)+len(unknown) > 0 {
			out = append(out, Candidate{Dependency: dep, InRange: in, Undecided: unknown})
		}
	}
	return out
}

// renamedCards adds to cards, for each dependency, a copy keyed to its purl of every card
// filed under another name of the same repository whose advisory (or an alias) known lists
// for the dependency's version. A GitHub repository renamed or transferred keeps its name and
// changes owner: the scan names pkg:github/cyan4973/lz4, the card pkg:github/lz4/lz4, and the
// vulnerabilities API, which follows the rename, lists the card's advisory for the scan's purl.
// Only a card of the same type and name under another namespace is copied, so an advisory that
// covers several packages never lends one package's targets to another. The copy is analyzed
// as a card of the dependency, in Select and in the engine alike. cards is returned unchanged
// when nothing is copied.
func renamedCards(cards *engine.CardSet, deps []appreach.Dependency, known map[string][]string) *engine.CardSet {
	if cards == nil || len(known) == 0 {
		return cards
	}
	ids := func(c *engine.Card) []string { return append([]string{c.Advisory}, c.Aliases...) }
	byID := map[string][]*engine.Card{}
	// have holds every id (advisory and aliases) a purl already has a card for, so a flaw
	// filed under different primary ids by the two names is not analyzed twice.
	have := map[[2]string]bool{}
	covered := func(purl string, c *engine.Card) bool {
		return slices.ContainsFunc(ids(c), func(id string) bool { return have[[2]string{purl, id}] })
	}
	for _, c := range cards.Cards {
		for _, id := range ids(c) {
			byID[id] = append(byID[id], c)
			have[[2]string{canonicalPurl(c.PURL), id}] = true
		}
	}
	var copies []*engine.Card
	for _, dep := range deps {
		for _, id := range known[dep.Purl+"@"+dep.Version] {
			for _, c := range byID[id] {
				if covered(dep.Purl, c) || !otherOwner(canonicalPurl(c.PURL), dep.Purl) {
					continue
				}
				for _, cid := range ids(c) {
					have[[2]string{dep.Purl, cid}] = true
				}
				renamed := *c
				renamed.PURL = dep.Purl
				copies = append(copies, &renamed)
			}
		}
	}
	if len(copies) == 0 {
		return cards
	}
	out := *cards
	out.Cards = append(slices.Clone(cards.Cards), copies...)
	return &out
}

// otherOwner reports whether two purls name the same package type and name under different
// namespaces: one repository under two owners.
func otherOwner(a, b string) bool {
	pa, errA := appreach.ParsePurl(a)
	pb, errB := appreach.ParsePurl(b)
	return errA == nil && errB == nil && pa.Type == pb.Type && pa.Name == pb.Name &&
		pa.Namespace != "" && pb.Namespace != "" && pa.Namespace != pb.Namespace
}

// GraphsNeeded returns the purls whose call graph the stitch needs: each candidate, and every
// dependency that leads to one in the resolved tree, since the project reaches a vulnerable
// function through them. A dependency with no graph on that route would turn the verdict
// unknown. The others are not worth mining.
func GraphsNeeded(deps []appreach.Dependency, candidates []Candidate) []string {
	parents := map[string][]string{}
	for _, d := range deps {
		for _, child := range d.Requires {
			parents[child] = append(parents[child], d.Purl)
		}
	}
	need := map[string]bool{}
	var walk func(string)
	walk = func(p string) {
		if need[p] {
			return
		}
		need[p] = true
		for _, parent := range parents[p] {
			walk(parent)
		}
	}
	for _, c := range candidates {
		walk(c.Dependency.Purl)
	}
	out := make([]string, 0, len(need))
	for p := range need {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// SkippedVerdicts reports each skipped dependency that has a card as unknown, so an unanalyzed
// dependency never reads as clean. An unpinned one has no version, so no card can be ruled
// out; a version left out by a conflict is pinned, so only the cards whose affected ranges
// contain it, or cannot exclude it, apply.
func SkippedVerdicts(skipped []Skipped, cards *engine.CardSet) []engine.AdvisoryVerdict {
	if cards == nil {
		return nil
	}
	var out []engine.AdvisoryVerdict
	for _, s := range skipped {
		for _, c := range cards.Cards {
			if canonicalPurl(c.PURL) != s.Purl {
				continue
			}
			if s.Reason == SkipVersionConflict && c.Affected.Contains(ecosystemOf(s.Purl), closureVersion(s.Purl, s.Version)) == affected.NotAffected {
				continue
			}
			out = append(out, engine.AdvisoryVerdict{Purl: s.Purl, Version: s.Version, Advisory: c.Advisory, Aliases: c.Aliases,
				Severity: c.Severity, Verdict: engine.Unknown, Reason: s.Reason})
		}
	}
	slices.SortStableFunc(out, func(a, b engine.AdvisoryVerdict) int {
		if a.Purl != b.Purl {
			return cmp.Compare(a.Purl, b.Purl)
		}
		return cmp.Compare(a.Advisory, b.Advisory)
	})
	return out
}

// ecosystemOf is the version ordering of a purl's type; the zero value when there is none,
// which leaves every range of its cards undecided.
func ecosystemOf(purl string) affected.Ecosystem {
	typ := purlType(purl)
	eco, _ := affected.ParseEcosystem(typ)
	return eco
}
