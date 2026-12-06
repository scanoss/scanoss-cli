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

// SkippedVerdicts reports each skipped dependency that has a card as unknown: its version is
// not known, so no card can be ruled out, and an unanalyzed dependency must not read as clean.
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
