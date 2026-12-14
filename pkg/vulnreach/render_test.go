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

func TestVEXPartialDependencyNotEntered(t *testing.T) {
	a, ok := vexAnalysis(engine.AdvisoryVerdict{
		Verdict: engine.Unreachable, Reason: engine.ReasonDependencyNotEntered, Partial: true,
	})
	if !ok || a.State != cdx.IASInTriage || a.Justification != "" || a.Detail != "unreachable (dependency_not_entered)" {
		t.Errorf("analysis = %+v, ok = %v", a, ok)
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
	want := map[string]string{"GHSA-r": "reachable", "GHSA-u": "unreachable", "GHSA-c": "conditional", "GHSA-k": "unknown"}
	for _, v := range *bom.Vulnerabilities {
		if v.Analysis.State != cdx.IASInTriage || v.Analysis.Justification != "" {
			t.Errorf("%s: expected triage without justification, got %+v", v.ID, v.Analysis)
		}
		var verdict string
		for _, prop := range *v.Properties {
			if prop.Name == "scanoss:reachability" {
				verdict = prop.Value
			}
		}
		if expected, ok := want[v.ID]; !ok || verdict != expected {
			t.Errorf("%s: unexpected statement with verdict %q", v.ID, verdict)
		}
		delete(want, v.ID)
		if v.ID == "GHSA-r" {
			if !strings.Contains(v.Analysis.Detail, "main.a -> yaml.load") || strings.Contains(v.Analysis.Detail, "main.b") {
				t.Errorf("detail is not the shortest chain: %q", v.Analysis.Detail)
			}
			if (*v.Affects)[0].Ref != "pkg:pypi/pyyaml@5.3.1" {
				t.Errorf("affects = %+v", *v.Affects)
			}
		}
	}
	if len(want) != 0 {
		t.Errorf("missing statements: %v", want)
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

func TestTriggerEvidence(t *testing.T) {
	trigger := engine.TargetStatus{Function: "open", Role: engine.RoleTrigger, Reachability: "reachable"}
	root := func(status string) engine.TargetStatus {
		return engine.TargetStatus{Function: "read", Role: engine.RoleRootCause, Reachability: status}
	}
	for _, tc := range []struct {
		name    string
		targets []engine.TargetStatus
		want    bool
	}{
		{"no root listed", []engine.TargetStatus{trigger}, true},
		{"unreachable root", []engine.TargetStatus{trigger, root("unreachable")}, true},
		{"unresolved root", []engine.TargetStatus{root(""), trigger}, true},
		{"unknown root", []engine.TargetStatus{trigger, root("unknown")}, true},
		{"root omitted by chain cap", []engine.TargetStatus{trigger, root("reachable")}, false},
		{"missing role", []engine.TargetStatus{trigger, {Reachability: "reachable"}}, false},
		{"unknown role", []engine.TargetStatus{{Role: "other", Reachability: "reachable"}}, false},
		{"missing status", []engine.TargetStatus{{Role: engine.RoleTrigger}}, false},
		{"unknown status", []engine.TargetStatus{{Role: engine.RoleTrigger, Reachability: "unknown"}}, false},
		{"no targets", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := engine.AdvisoryVerdict{
				Verdict: engine.Reachable, Targets: tc.targets,
				CallChains: []engine.Chain{{Target: "open", Role: engine.RoleTrigger, Frames: []engine.Frame{{Name: "app"}, {Name: "open"}}}},
			}
			table := renderTable(&Report{Verdicts: []engine.AdvisoryVerdict{v}})
			a, ok := vexAnalysis(v)
			if !ok || a.State != cdx.IASInTriage {
				t.Fatalf("analysis = %+v, ok = %v", a, ok)
			}
			for _, text := range []string{table, a.Detail} {
				if strings.Contains(text, "trigger only; no confirmed path to the root cause") != tc.want || !strings.Contains(text, "app -> open") {
					t.Errorf("want trigger-only note = %v and shortest chain, got %q", tc.want, text)
				}
			}
		})
	}
}

func TestConditionalTriggerKeepsReason(t *testing.T) {
	v := engine.AdvisoryVerdict{
		Verdict: engine.Conditional, Reason: engine.ReasonConditionsNotMet,
		Targets: []engine.TargetStatus{{Function: "open", Role: engine.RoleTrigger, Reachability: "reachable"}},
	}
	report := &Report{Verdicts: []engine.AdvisoryVerdict{v}}
	table := renderTable(report)
	if !strings.Contains(table, "trigger only") || !strings.Contains(table, "condition is not met") {
		t.Errorf("table lost the trigger or condition: %s", table)
	}
	a, ok := vexAnalysis(v)
	if !ok || a.State != cdx.IASInTriage || !strings.Contains(a.Detail, v.Reason) || !strings.Contains(a.Detail, "trigger only") {
		t.Errorf("analysis = %+v, ok = %v", a, ok)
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
	for _, id := range []string{"GHSA-test-load", "GHSA-test-dump", "GHSA-test-markupsafe"} {
		if got[id] != cdx.IASInTriage {
			t.Errorf("%s: %q, want in_triage", id, got[id])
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
		"no call chain from your code reaches a card target",
		"which may be a trigger rather than the root cause",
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

func TestNPMCopyEvidence(t *testing.T) {
	closure := fixtureClosure(t, "testdata/closure/npm-nested")
	wrong := engine.Chain{Frames: []engine.Frame{
		{Component: "pkg:npm/express@4.12.4", Function: "wrong"},
		{Component: "pkg:npm/qs@2.4.2", Function: "parser"},
		{Component: "pkg:npm/other@1.0.0", Function: "wrongTarget"},
	}}
	valid := engine.Chain{Frames: []engine.Frame{
		{Component: "pkg:generic/project", Function: "app"},
		{Component: "pkg:npm/body-parser@1.9.0", Function: "valid"},
		{Component: "pkg:npm/qs@2.4.2", Function: "parser"},
		{Component: "pkg:npm/other@1.0.0", Function: "validTarget"},
	}}
	for _, tc := range []struct {
		name    string
		chains  []engine.Chain
		warning string
	}{
		{"hoisted", []engine.Chain{valid}, ""},
		{"nested", []engine.Chain{wrong}, "all reported chains conflict"},
		{"mixed", []engine.Chain{wrong, valid}, "some reported chains conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := engine.AdvisoryVerdict{Purl: "pkg:npm/other", Version: "1.0.0", Advisory: "GHSA-test", Verdict: engine.Reachable, CallChains: tc.chains}
			r := &Report{Verdicts: []engine.AdvisoryVerdict{v}}
			r.checkNPMCopies(closure)
			if tc.warning != "" {
				want := NPMCopyMismatch{Purl: v.Purl, Version: v.Version, Advisory: v.Advisory, From: "pkg:npm/express@4.12.4", To: "pkg:npm/qs@2.4.2", LockedVersion: "2.2.4"}
				if len(r.NPMCopyMismatches) != 1 || r.NPMCopyMismatches[0] != want {
					t.Fatalf("mismatches = %+v", r.NPMCopyMismatches)
				}
			}
			vex, err := renderVEX(r, "test")
			if err != nil {
				t.Fatal(err)
			}
			for _, out := range []string{renderTable(r), vex} {
				if !strings.Contains(out, tc.warning) || strings.Contains(out, "wrong") || strings.Contains(out, "validTarget") != (tc.name != "nested") {
					t.Errorf("unexpected chain or warning: %s", out)
				}
			}
			if !strings.Contains(vex, "in_triage") || strings.Contains(vex, vexChainProp) != (tc.name != "nested") || FailOnReachable.Count(r) != 1 {
				t.Errorf("VEX properties or fail-on changed: %s", vex)
			}
			data, err := Render(r, FormatJSON, "test")
			if err != nil || strings.Contains(data, "npm_copy_mismatches") != (tc.warning != "") || strings.Contains(data, "wrongTarget") != (tc.warning != "") {
				t.Errorf("raw evidence: %v %s", err, data)
			}
		})
	}
}
