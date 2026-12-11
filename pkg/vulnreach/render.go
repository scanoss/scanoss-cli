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

func renderTable(report *Report) string {
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "DEPENDENCY\tADVISORY\tVERDICT\tREASON\tSHORTEST CHAIN")
	for _, v := range report.Verdicts {
		_, _ = fmt.Fprintf(w, "%s@%s\t%s\t%s\t%s\t%s\n", strings.TrimPrefix(v.Purl, "pkg:"), v.Version, v.Advisory, v.Verdict, dash(v.Reason), dash(shortestChain(v)))
	}
	_ = w.Flush()
	if len(report.Verdicts) == 0 {
		b.WriteString("no advisory with a card applies to a dependency of this project\n")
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
	for _, c := range report.InvalidCards {
		fmt.Fprintf(&b, "invalid card (not analyzed): %s\n", c)
	}
	return b.String()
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
