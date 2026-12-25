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
	"encoding/json"
	"fmt"
	"iter"
	"slices"
	"strings"
	"text/tabwriter"

	engine "github.com/scanoss/reach/vulnreach"
)

// Format is a format Render writes a report in.
type Format string

// Formats.
const (
	FormatTable Format = "table"
	FormatJSON  Format = "json"
	FormatVEX   Format = "cyclonedx-vex"
)

// ParseFormat reads a --format value.
func ParseFormat(s string) (Format, error) {
	switch f := Format(strings.ToLower(strings.TrimSpace(s))); f {
	case FormatTable, FormatJSON, FormatVEX:
		return f, nil
	}
	return "", fmt.Errorf("unsupported format %q (want table, json or cyclonedx-vex)", s)
}

// Render writes the report in format. project names the project in the VEX metadata.
func Render(report *Report, format Format, project string) (string, error) {
	switch format {
	case FormatTable:
		return renderTable(report), nil
	case FormatJSON:
		out, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return "", fmt.Errorf("error encoding results: %w", err)
		}
		return string(out), nil
	case FormatVEX:
		return renderVEX(report, project)
	}
	return "", fmt.Errorf("vulnreach: unsupported format %q", format)
}

// displayVerdicts leaves the JSON evidence intact. Table and VEX must not
// present a chain to the wrong copy as proof, even if it is the shortest.
func (r *Report) displayVerdicts() iter.Seq2[engine.AdvisoryVerdict, string] {
	return func(yield func(engine.AdvisoryVerdict, string) bool) {
		omit := make(map[int]map[int]bool)
		for _, m := range r.NPMCopyMismatches {
			if omit[m.VerdictIndex] == nil {
				omit[m.VerdictIndex] = make(map[int]bool)
			}
			omit[m.VerdictIndex][m.ChainIndex] = true
		}
		for i, v := range r.Verdicts {
			note := ""
			if skip := omit[i]; skip != nil {
				chains := v.CallChains
				v.CallChains = nil
				for j, c := range chains {
					if !skip[j] && len(c.Frames) > 0 {
						v.CallChains = append(v.CallChains, c)
					}
				}
				note = "some reported chains conflict with the npm lockfile"
				if len(v.CallChains) == 0 {
					note = "all reported chains conflict with the npm lockfile; version path unconfirmed"
				}
			}
			if !yield(v, note) {
				return
			}
		}
	}
}

// shortestChain renders the shortest call chain of a verdict as "a -> b -> c", or "" for none.
func shortestChain(v engine.AdvisoryVerdict) string {
	var best []engine.Frame
	for _, c := range v.CallChains {
		if len(c.Frames) > 0 && (best == nil || len(c.Frames) < len(best)) {
			best = c.Frames
		}
	}
	names := make([]string, len(best))
	for i, f := range best {
		names[i] = cmp.Or(f.Name, f.Function)
	}
	return strings.Join(names, " -> ")
}

// collapseAbove is how many undecided verdicts (unknown, not_analyzed) the table lists one per
// row; above it they are counted by reason.
const collapseAbove = 15

// tableLegend explains the verdicts in a sentence each.
const tableLegend = `legend:
  reachable     a chain reaches a card target, which may be a trigger rather than the root cause
  conditional   a chain reaches a card target, but an advisory condition is not met or not decided
  unreachable   no call chain from your code reaches a card target
  unknown       the analysis could not decide (see why); never read as unreachable
  not_analyzed  no usable card for the advisory
`

func renderTable(report *Report) string {
	var b strings.Builder
	undecided := 0
	for _, v := range report.Verdicts {
		if v.Verdict == engine.Unknown || v.Verdict == engine.NotAnalyzed {
			undecided++
		}
	}
	collapse := !report.ListAll && undecided > collapseAbove
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "DEPENDENCY\tADVISORY\tVERDICT\tWHY\tSHORTEST CHAIN")
	for v, note := range report.displayVerdicts() {
		if collapse && (v.Verdict == engine.Unknown || v.Verdict == engine.NotAnalyzed) {
			continue
		}
		_, _ = fmt.Fprintf(w, "%s@%s\t%s\t%s\t%s\t%s\n", strings.TrimPrefix(v.Purl, "pkg:"), v.Version, v.Advisory, v.Verdict, report.whyWithCode(v, note), dash(shortestChain(v)))
	}
	_ = w.Flush()
	if len(report.Verdicts) == 0 {
		b.WriteString("no advisory with a card applies to a dependency of this project\n")
	}
	if collapse {
		for _, verdict := range []engine.Verdict{engine.Unknown, engine.NotAnalyzed} {
			report.writeCounts(&b, verdict)
		}
		b.WriteString("(every row: --all, or --format json)\n")
	}
	b.WriteString("\n")
	b.WriteString(summaryLine(report))
	for _, s := range report.Skipped {
		if s.Manifest != "" {
			fmt.Fprintf(&b, "not analyzed: %s %s (%s, from %s)\n", strings.TrimPrefix(s.Purl, "pkg:"), s.Version, s.Reason, s.Manifest)
			continue
		}
		fmt.Fprintf(&b, "not analyzed: %s %s (%s)\n", strings.TrimPrefix(s.Purl, "pkg:"), s.Version, s.Reason)
	}
	for _, g := range report.Graphs {
		if !g.Graph {
			fmt.Fprintf(&b, "no graph: %s@%s: %s\n", strings.TrimPrefix(g.Purl, "pkg:"), g.Version, g.Reason)
		}
	}
	writeCopied(&b, report.CopiedCode)
	for _, c := range report.InvalidCards {
		fmt.Fprintf(&b, "invalid card (not analyzed): %s\n", c)
	}
	if len(report.Verdicts) > 0 {
		b.WriteString("\n" + tableLegend)
	}
	return b.String()
}

// copiedWords say what the state of copied code means.
var copiedWords = map[CopiedState]string{
	CopiedVulnerable:  "has the vulnerable code",
	CopiedFixed:       "has the fix",
	CopiedPartlyFixed: "has the fix in some functions only",
	CopiedUndecided:   "is neither the vulnerable code nor the fix",
}

// writeCopied writes a line for each advisory of the copied code, with the functions that decide it.
func writeCopied(b *strings.Builder, copied []CopiedCode) {
	if len(copied) == 0 {
		return
	}
	b.WriteString("\ncopied code (components found only in snippets):\n")
	notFound := map[string]int{}
	var order []string
	for _, c := range copied {
		if c.State == CopiedNotFound {
			if notFound[c.Purl]++; notFound[c.Purl] == 1 {
				order = append(order, c.Purl)
			}
			continue
		}
		var where []string
		for _, f := range c.Functions {
			if c.State == CopiedVulnerable && f.State != CopiedVulnerable {
				continue // of another copy, or not known to have the flaw
			}
			where = append(where, fmt.Sprintf("%s at %s:%d", f.Function, f.File, f.StartLine))
		}
		words := copiedWords[c.State]
		if c.OriginPurl != "" {
			words += " of " + strings.TrimPrefix(c.OriginPurl, "pkg:")
		}
		fmt.Fprintf(b, "  %s  %s: %s (%s)\n", strings.TrimPrefix(c.Purl, "pkg:"), c.Advisory, words, strings.Join(where, ", "))
		if r := c.Reachability; r != nil {
			line := string(r.Verdict)
			if r.Reason != "" {
				line += ": " + cmp.Or(reasonWords[r.Reason], r.Reason)
			}
			if len(r.CallChains) > 0 {
				line += ": " + shortestChain(engine.AdvisoryVerdict{CallChains: r.CallChains[:1]})
			}
			fmt.Fprintf(b, "    %s\n", line)
		}
	}
	for _, purl := range order {
		fmt.Fprintf(b, "  %s  %d more: the functions the fix changed were not found in the copied files\n", strings.TrimPrefix(purl, "pkg:"), notFound[purl])
	}
	b.WriteString("\n")
}

// writeCounts writes the verdicts of one kind counted by why, most first.
func (report *Report) writeCounts(b *strings.Builder, verdict engine.Verdict) {
	counts := map[string]int{}
	var order []string
	for v, note := range report.displayVerdicts() {
		if v.Verdict != verdict {
			continue
		}
		line := report.whyWithCode(v, note)
		if counts[line] == 0 {
			order = append(order, line)
		}
		counts[line]++
	}
	if len(order) == 0 {
		return
	}
	slices.SortStableFunc(order, func(x, y string) int { return counts[y] - counts[x] })
	total := 0
	for _, line := range order {
		total += counts[line]
	}
	label := "not decided"
	if verdict == engine.NotAnalyzed {
		label = "without a usable card"
	}
	fmt.Fprintf(b, "\n%s: %d %s\n", verdict, total, label)
	for _, line := range order {
		fmt.Fprintf(b, "  %5d  %s\n", counts[line], line)
	}
}

// reasonWords say a reason code in words.
var reasonWords = map[string]string{
	SkipVersionConflict:                  "another version of this package is the one analyzed",
	SkipUnpinned:                         "the version is not pinned",
	engine.ReasonDependencyWithoutGraph:  "no call graph or source for this dependency version",
	ReasonServerGraphStale:               "graph outdated on server; analyze it locally or wait for it to be mined again",
	engine.ReasonUnresolvedTargets:       "functions the card names are not in this version",
	engine.ReasonNoTargetResolved:        "no function the card names is in this version",
	engine.ReasonLenientTargetResolution: "the card's functions matched by name only, so unreachable is not claimed",
	engine.ReasonAffectedRangeUnknown:    "the card does not say whether this version is affected",
	engine.ReasonNoCard:                  "no card for this advisory",
	engine.ReasonNoSink:                  "the card names no vulnerable function",
	ReasonCardParked:                     "card parked (low confidence)",
	"ambiguous_symbol":                   "a function the card names is defined more than once",
	"ambiguous_dispatch":                 "a call on the way could go to several functions",
	"unresolved_dispatch":                "a call on the way could not be resolved",
	"search_capped":                      "the search for a call chain hit its limit",
	"defined_in_project":                 "your project defines the same function outside the vendored copy",
	"dependency_entry_point_only":        "only the dependency's own entry points reach it",
	"no_containing_function":             "the vulnerable code is outside any function",
	"only_from_uncalled_code":            "only code nothing calls reaches it",
	ReasonThroughPointer:                 "a table holds its address; who calls it through the pointer is not known",
	ReasonNoKnownCallers:                 "no call to the copied function was found",
	ReasonFunctionNotInGraph:             "the project's call graph does not have the copied function",
	ReasonOnlyVendoredEntry:              "only programs of other projects' code, such as a library's examples, reach it",
	ReasonProjectTooLarge:                "the project has too much C and C++ code to read all of it, and no entry point was found in the part read",
	ReasonGraphFailed:                    "the project's call graph could not be built",
	engine.ReasonConditionsNotMet:        "but the advisory's condition is not met in your code",
	engine.ReasonConditionsNotMetPartial: "but the advisory's condition is not met (the card may be incomplete)",
	engine.ReasonPartialCard:             "but the card may miss part of the flaw",
	engine.ReasonDependencyNotEntered:    "your code never calls into this dependency",
}

// why says in words why a verdict is what it is.
func (report *Report) why(v engine.AdvisoryVerdict) string {
	switch v.Verdict {
	case engine.Reachable:
		return "a call chain from your code reaches " + reachedTarget(v)
	case engine.Conditional:
		tail, ok := reasonWords[v.Reason]
		if !ok || !strings.HasPrefix(tail, "but ") {
			tail = "but a condition of the advisory could not be decided"
		}
		return "a chain reaches " + reachedTarget(v) + ", " + tail
	case engine.Unreachable:
		if text, ok := reasonWords[v.Reason]; ok && !strings.HasPrefix(text, "but ") {
			return text
		}
		return "no call chain from your code reaches a card target"
	}
	if text, ok := reasonWords[v.Reason]; ok {
		return text
	}
	return dash(v.Reason)
}

const triggerOnlyNote = " (trigger only; no confirmed path to the root cause)"

// The engine caps the list of shortest chains. A trigger may be the only chain
// shown even when the graph also reaches a root cause.
func triggerOnly(v engine.AdvisoryVerdict) bool {
	if v.Verdict != engine.Reachable && v.Verdict != engine.Conditional {
		return false
	}
	found := false
	for _, target := range v.Targets {
		if target.Reachability != "reachable" {
			continue
		}
		if target.Role != engine.RoleTrigger {
			return false
		}
		found = true
	}
	return found
}

// whyWithCode is why, followed for an undecided verdict by its reason code, which scripts and
// the documentation use.
func (report *Report) whyWithCode(v engine.AdvisoryVerdict, note string) string {
	line := report.why(v)
	if note != "" {
		if len(v.CallChains) == 0 && (v.Verdict == engine.Reachable || v.Verdict == engine.Conditional) {
			line = note
			if v.Reason != "" {
				line += " (" + v.Reason + ")"
			}
		} else {
			line += "; " + note
		}
	}
	if triggerOnly(v) {
		return line + triggerOnlyNote
	}
	if v.Verdict != engine.Unknown && v.Verdict != engine.NotAnalyzed || v.Reason == "" || line == v.Reason || strings.HasSuffix(line, ")") {
		return line
	}
	return line + " (" + v.Reason + ")"
}

// reachedTarget is the function a reachable verdict's shortest chain ends at.
func reachedTarget(v engine.AdvisoryVerdict) string {
	var best []engine.Frame
	for _, c := range v.CallChains {
		if len(c.Frames) > 0 && (best == nil || len(c.Frames) < len(best)) {
			best = c.Frames
		}
	}
	if len(best) > 0 {
		last := best[len(best)-1]
		return cmp.Or(last.Name, last.Function)
	}
	for _, t := range v.Targets {
		if t.Reachability == "reachable" {
			return t.Function
		}
	}
	return "a card target"
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// summaryLine counts verdicts, in order of concern.
func summaryLine(report *Report) string {
	var parts []string
	for _, v := range []engine.Verdict{engine.Reachable, engine.Conditional, engine.Unknown, engine.Unreachable, engine.NotAnalyzed} {
		if n := report.Summary[v]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, v))
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "0 findings")
	}
	return "summary: " + strings.Join(parts, ", ") + "\n"
}

// FailOn is the weakest verdict that fails a run: each level fails on its own verdict and on
// every one more severe.
type FailOn string

// Fail-on levels.
const (
	FailOnReachable   FailOn = "reachable"
	FailOnConditional FailOn = "conditional"
	FailOnUnknown     FailOn = "unknown"
)

// ParseFailOn reads a --fail-on value; the empty string is no threshold.
func ParseFailOn(s string) (FailOn, error) {
	switch f := FailOn(strings.ToLower(strings.TrimSpace(s))); f {
	case "", FailOnReachable, FailOnConditional, FailOnUnknown:
		return f, nil
	}
	return "", fmt.Errorf("unsupported --fail-on %q (want reachable, conditional or unknown)", s)
}

// Count returns how many verdicts of the report are at or above the threshold.
func (f FailOn) Count(report *Report) int {
	var failing []engine.Verdict
	switch f {
	case FailOnUnknown:
		failing = []engine.Verdict{engine.Reachable, engine.Conditional, engine.Unknown}
	case FailOnConditional:
		failing = []engine.Verdict{engine.Reachable, engine.Conditional}
	case FailOnReachable:
		failing = []engine.Verdict{engine.Reachable}
	}
	n := 0
	for _, v := range report.Verdicts {
		if slices.Contains(failing, v.Verdict) {
			n++
		}
	}
	return n
}
