// SPDX-License-Identifier: MIT

package main

import (
	"strings"
	"testing"

	vr "github.com/scanoss/reach/vulnreach"
)

// No worker or live dependency sources required.
func TestFragmentContract(t *testing.T) {
	const probe = `{
        "schema_version": "graph-fragment-1.43",
        "scan_metadata": {
            "ecosystem": "node", "tool_name": "reach-miner",
            "root_module": "express", "tool_version": "reach-v0.82.0",
            "graph_algo_version": "graph-algo-node-23", "function_count": 1
        },
        "functions": [{"key":"express.example"}]
    }`
	npm := fixtures[0]
	key := component(npm.deps[0])
	if _, err := decode([]byte(probe), npm, key); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ old, bad string }{
		{"node-23", "node-22"},
		{"reach-v0.82.0", "reach-v0.79.0"},
		{"graph-fragment-1.43", "unknown"},
		{"express", "qs"},
		{`"function_count": 1`, `"function_count": 2`},
		{`[{"key":"express.example"}]`, `[]`},
		{`"functions"`, `broken`},
	} {
		if _, err := decode([]byte(strings.Replace(probe, tc.old, tc.bad, 1)), npm, key); err == nil {
			t.Errorf("accepted %q replaced by %q", tc.old, tc.bad)
		}
	}
}

func TestTransitiveEvidence(t *testing.T) {
	f := fixtures[0]
	target := component(f.deps[2])
	frames := []vr.Frame{
		{Component: "pkg:generic/project"},
		{Component: component(f.deps[1]).String()},
		{Component: target.String(), Function: f.function},
	}
	v := vr.AdvisoryVerdict{
		Purl: target.Purl, Version: target.Version, Advisory: f.advisory, Verdict: vr.Reachable,
		Targets:    []vr.TargetStatus{{Function: f.function, Resolved: []string{f.function}, Reachability: "reachable"}},
		CallChains: []vr.Chain{{Target: f.function, Frames: frames}},
	}
	check := func(wantPass bool) {
		t.Helper()
		err := f.check(&vr.Report{Verdicts: []vr.AdvisoryVerdict{v}}, v.Verdict)
		if (err == nil) != wantPass {
			t.Fatalf("expected pass=%v, got %v", wantPass, err)
		}
	}
	check(true)
	v.Direct = true
	check(false)
	v.Direct = false
	frames[1].Component = "pkg:generic/project"
	check(false)
	v.Verdict = vr.Unreachable
	v.Targets[0].Reachability = "unreachable"
	check(false)
	v.CallChains = nil
	check(true)
}
