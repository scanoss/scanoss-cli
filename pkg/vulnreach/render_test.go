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
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	engine "github.com/scanoss/reach/vulnreach"
)

func sample() *Report {
	chain := []engine.Chain{
		{Target: "yaml.load", Frames: []engine.Frame{{Name: "main.a"}, {Name: "main.b"}, {Name: "yaml.load"}}},
		{Target: "yaml.load", Frames: []engine.Frame{{Name: "main.a"}, {Name: "yaml.load"}}},
	}
	report := &Report{Summary: map[engine.Verdict]int{}, Verdicts: []engine.AdvisoryVerdict{
		{Purl: "pkg:pypi/pyyaml", Version: "5.3.1", Advisory: "GHSA-r", Aliases: []string{"CVE-1"}, Severity: "HIGH", Verdict: engine.Reachable, CallChains: chain},
		{Purl: "pkg:pypi/pyyaml", Version: "5.3.1", Advisory: "GHSA-u", Severity: "MEDIUM", Verdict: engine.Unreachable},
		{Purl: "pkg:pypi/pyyaml", Version: "5.3.1", Advisory: "GHSA-c", Verdict: engine.Conditional, Reason: "conditions_undetermined"},
		{Purl: "pkg:pypi/six", Version: "1.0", Advisory: "GHSA-k", Severity: "weird", Verdict: engine.Unknown, Reason: engine.ReasonDependencyWithoutGraph},
		{Purl: "pkg:pypi/six", Version: "1.0", Advisory: "GHSA-n", Verdict: engine.NotAnalyzed, Reason: engine.ReasonNoCard},
	}}
	for _, v := range report.Verdicts {
		report.Summary[v.Verdict]++
	}
	return report
}

// Each verdict maps to its VEX state: reachable is exploitable, unreachable is not affected for
// code that is not reachable, conditional and unknown stay in triage, and not_analyzed says
// nothing.
func TestVEXMapping(t *testing.T) {
	for _, tc := range []struct {
		verdict       engine.Verdict
		state         cdx.ImpactAnalysisState
		justification cdx.ImpactAnalysisJustification
		ok            bool
	}{
		{engine.Reachable, cdx.IASExploitable, "", true},
		{engine.Unreachable, cdx.IASNotAffected, cdx.IAJCodeNotReachable, true},
		{engine.Conditional, cdx.IASInTriage, "", true},
		{engine.Unknown, cdx.IASInTriage, "", true},
		{engine.NotAnalyzed, "", "", false},
	} {
		a, ok := vexAnalysis(engine.AdvisoryVerdict{Verdict: tc.verdict})
		if ok != tc.ok || a.State != tc.state || a.Justification != tc.justification {
			t.Errorf("%s: %+v ok=%v", tc.verdict, a, ok)
		}
	}
}

func TestRenderVEX(t *testing.T) {
	out, err := Render(sample(), FormatVEX, "demo")
	if err != nil {
		t.Fatal(err)
	}
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(strings.NewReader(out), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatalf("not CycloneDX: %v", err)
	}
	if bom.SpecVersion != cdx.SpecVersion1_6 {
		t.Errorf("spec version = %v", bom.SpecVersion)
	}
	if bom.Vulnerabilities == nil || len(*bom.Vulnerabilities) != 4 {
		t.Fatalf("vulnerabilities = %+v", bom.Vulnerabilities)
	}
	states := map[string]cdx.ImpactAnalysisState{}
	for _, v := range *bom.Vulnerabilities {
		states[v.ID] = v.Analysis.State
		if v.ID == "GHSA-n" {
			t.Error("not_analyzed has a statement")
		}
		if v.ID == "GHSA-r" {
			if !strings.Contains(v.Analysis.Detail, "main.a -> yaml.load") || strings.Contains(v.Analysis.Detail, "main.b") {
				t.Errorf("detail is not the shortest chain: %q", v.Analysis.Detail)
			}
			if (*v.Affects)[0].Ref != "pkg:pypi/pyyaml@5.3.1" {
				t.Errorf("affects = %+v", *v.Affects)
			}
		}
	}
	want := map[string]cdx.ImpactAnalysisState{"GHSA-r": cdx.IASExploitable, "GHSA-u": cdx.IASNotAffected, "GHSA-c": cdx.IASInTriage, "GHSA-k": cdx.IASInTriage}
	for id, state := range want {
		if states[id] != state {
			t.Errorf("%s: state %q, want %q", id, states[id], state)
		}
	}
	if !bytes.Contains([]byte(out), []byte(`"justification": "code_not_reachable"`)) {
		t.Error("no code_not_reachable justification")
	}
}

func TestRenderTable(t *testing.T) {
	out, err := Render(sample(), FormatTable, "demo")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"DEPENDENCY", "pypi/pyyaml@5.3.1", "GHSA-r", "reachable", "main.a -> yaml.load", "dependency_without_graph", "summary: 1 reachable, 1 conditional, 1 unknown, 1 unreachable, 1 not_analyzed"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
}

func TestRenderJSON(t *testing.T) {
	out, err := Render(sample(), FormatJSON, "demo")
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		Verdicts []struct{ Advisory, Verdict string }
		Summary  map[string]int
	}
	if err := json.Unmarshal([]byte(out), &back); err != nil || len(back.Verdicts) != 5 || back.Summary["reachable"] != 1 {
		t.Errorf("%v %+v", err, back)
	}
}

// Each --fail-on level fails on its verdict and every one more severe.
func TestFailOn(t *testing.T) {
	report := sample()
	for level, want := range map[FailOn]int{"": 0, FailOnReachable: 1, FailOnConditional: 2, FailOnUnknown: 3} {
		if got := level.Count(report); got != want {
			t.Errorf("%q: %d, want %d", level, got, want)
		}
	}
	if _, err := ParseFailOn("high"); err == nil {
		t.Error("an unknown level was accepted")
	}
	if _, err := ParseFormat("sarif"); err == nil {
		t.Error("an unknown format was accepted")
	}
}

// On a project the engine analyzed, the VEX carries each verdict as its state.
func TestVEXOfPythonProject(t *testing.T) {
	out, err := Render(analyzeFixture(t, "pyproject"), FormatVEX, "pyproject")
	if err != nil {
		t.Fatal(err)
	}
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(strings.NewReader(out), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatal(err)
	}
	got := map[string]cdx.ImpactAnalysisState{}
	for _, v := range *bom.Vulnerabilities {
		got[v.ID] = v.Analysis.State
	}
	want := map[string]cdx.ImpactAnalysisState{"GHSA-test-load": cdx.IASExploitable, "GHSA-test-dump": cdx.IASNotAffected, "GHSA-test-markupsafe": cdx.IASInTriage}
	for id, state := range want {
		if got[id] != state {
			t.Errorf("%s: %q, want %q", id, got[id], state)
		}
	}
}

// The rules version the server answered with is recorded in the JSON report and on the VEX document.
func TestRulesVersionRecorded(t *testing.T) {
	report := sample()
	report.VulnRulesVersion = "vulnerabilities@v9"
	out, err := Render(report, FormatJSON, "demo")
	if err != nil || !strings.Contains(out, `"vuln_rules_version": "vulnerabilities@v9"`) {
		t.Errorf("json: %v\n%s", err, out)
	}
	out, err = Render(report, FormatVEX, "demo")
	if err != nil || !strings.Contains(out, "scanoss:vuln_rules_version") || !strings.Contains(out, "vulnerabilities@v9") {
		t.Errorf("vex: %v\n%s", err, out)
	}
	if out, _ := Render(sample(), FormatVEX, "demo"); strings.Contains(out, "vuln_rules_version") {
		t.Error("an offline report names a rules version")
	}
}

// The table is for a person: each verdict says why in words, decisive verdicts are listed one
// per row, and a flood of undecided ones (hundreds of version_conflict rows) is counted by
// reason instead of listed. A parked card says so. A legend explains the verdicts.
func TestRenderTableForPeople(t *testing.T) {
	report := sample()
	parked := engine.AdvisoryVerdict{Purl: "pkg:cargo/regex", Version: "1.5.4", Advisory: "GHSA-m5pq", Verdict: engine.NotAnalyzed, Reason: ReasonCardParked}
	report.Verdicts = append(report.Verdicts, parked)
	for i := range 40 {
		report.Verdicts = append(report.Verdicts, engine.AdvisoryVerdict{Purl: "pkg:golang/golang.org/x/net", Version: "v0.0.1", Advisory: fmt.Sprintf("GO-2026-%04d", i), Verdict: engine.Unknown, Reason: SkipVersionConflict})
	}
	report.Summary = map[engine.Verdict]int{}
	for _, v := range report.Verdicts {
		report.Summary[v.Verdict]++
	}
	out, err := Render(report, FormatTable, "demo")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"WHY",
		"a call chain from your code reaches yaml.load",
		"no call chain from your code reaches the vulnerable functions",
		"unknown: 41 not decided",
		"40  another version of this package is the one analyzed (version_conflict)",
		"card parked (low confidence)",
		"legend:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "GO-2026-0007") {
		t.Errorf("the undecided rows are listed one by one:\n%s", out)
	}
	report.ListAll = true
	if out, _ := Render(report, FormatTable, "demo"); !strings.Contains(out, "GO-2026-0007") {
		t.Errorf("ListAll does not list every row:\n%s", out)
	}
}

// A parked card filed under another owner of the copy's repository (lz4/lz4 for a copy scanned as
// cyan4973/lz4, renamed to it before the analysis) still labels the copy's verdict as parked.
func TestNoteNoSinkFollowsRenamedCards(t *testing.T) {
	parked := "No card: the generated card could not be confirmed automatically (no fix commit), so it gives no verdict until a person reviews it."
	cards := &engine.CardSet{Cards: []*engine.Card{
		{Advisory: "CVE-2021-3520", PURL: "pkg:github/lz4/lz4", Provenance: engine.Provenance{NoSink: parked}},
	}}
	v := engine.AdvisoryVerdict{Purl: "pkg:github/cyan4973/lz4", Version: "v1.9.2", Advisory: "CVE-2021-3520", Verdict: engine.NotAnalyzed, Reason: engine.ReasonNoSink}
	report := &Report{Verdicts: []engine.AdvisoryVerdict{v}}
	noteNoSink(report, cards)
	if got := report.why(report.Verdicts[0]); got != "card parked (low confidence)" {
		t.Errorf("why = %q, want the parked label", got)
	}
}

// A parked card is a reason of its own in every output, not only the table: JSON (which Earnie
// reads) says card_parked, and lists the parked cards with the reason vuln_rules parked them for.
// A card with no sink that is not parked keeps no_sink.
func TestParkedCardIsAReasonInJSON(t *testing.T) {
	parkedText := "No card: the generated card could not be confirmed automatically (targets_not_in_fix), so it gives no verdict until the generator or the adjudication gate improves."
	cards := &engine.CardSet{Cards: []*engine.Card{
		{Advisory: "GHSA-qgmg", PURL: "pkg:npm/validator", Provenance: engine.Provenance{NoSink: parkedText}},
		{Advisory: "GHSA-bump", PURL: "pkg:npm/validator", Provenance: engine.Provenance{NoSink: "dependency bump"}},
	}}
	report := &Report{Summary: map[engine.Verdict]int{engine.NotAnalyzed: 2}, Verdicts: []engine.AdvisoryVerdict{
		{Purl: "pkg:npm/validator", Version: "10.11.0", Advisory: "GHSA-qgmg", Verdict: engine.NotAnalyzed, Reason: engine.ReasonNoSink},
		{Purl: "pkg:npm/validator", Version: "10.11.0", Advisory: "GHSA-bump", Verdict: engine.NotAnalyzed, Reason: engine.ReasonNoSink},
	}}
	noteNoSink(report, cards)
	out, err := Render(report, FormatJSON, "demo")
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Verdicts []struct{ Advisory, Reason string } `json:"verdicts"`
		Parked   []struct {
			Purl, Version, Advisory string
			ParkReason              string `json:"park_reason"`
		} `json:"parked_cards"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, v := range got.Verdicts {
		reasons[v.Advisory] = v.Reason
	}
	if reasons["GHSA-qgmg"] != ReasonCardParked || reasons["GHSA-bump"] != engine.ReasonNoSink {
		t.Errorf("reasons = %v, want the parked card card_parked and the other no_sink", reasons)
	}
	if len(got.Parked) != 1 || got.Parked[0].Advisory != "GHSA-qgmg" || got.Parked[0].Version != "10.11.0" || got.Parked[0].ParkReason != "targets_not_in_fix" {
		t.Errorf("parked_cards = %+v, want GHSA-qgmg with park_reason targets_not_in_fix", got.Parked)
	}
	if table, _ := Render(report, FormatTable, "demo"); !strings.Contains(table, "card parked (low confidence)") {
		t.Errorf("the table lost the parked label:\n%s", table)
	}
}
