// SPDX-License-Identifier: MIT

package aiusage

import (
	"context"
	"testing"
)

// A dangerous call is an agent_tool finding only when an agent tool runs it, and the finding
// names that tool as its entry point, with reachability off too.
func TestScanReportsAgentToolsOnlyFromATool(t *testing.T) {
	for _, reach := range []bool{false, true} {
		report, err := Scan(context.Background(), "testdata/agenttools/project", Options{RulesDir: "testdata/agenttools/rules", Reachability: reach})
		if err != nil {
			t.Fatal(err)
		}
		got := map[int]string{}
		for _, f := range report.Findings {
			if f.Category != CategoryAgentTool {
				continue
			}
			if f.Reachability != "reachable" || f.EntryPoint == nil {
				t.Fatalf("reach=%v: line %d: reachability %q entry %v", reach, f.Line, f.Reachability, f.EntryPoint)
			}
			got[f.Line] = f.EntryPoint.Kind
		}
		want := map[int]string{11: "langchain_entry", 22: "mcp_entry"}
		if len(got) != len(want) || got[11] != want[11] || got[22] != want[22] {
			t.Fatalf("reach=%v: agent_tool findings by line = %v, want %v (os.system in maintenance, which no tool runs, is not one)", reach, got, want)
		}
	}
}
