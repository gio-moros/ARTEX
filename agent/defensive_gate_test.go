package agent

import (
	"context"
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// fakeTool records whether its handler ran, under a chosen Name.
func fakeTool(name string, ran *bool) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        name,
		Description: "test tool",
		Schema:      map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			*ran = true
			return actool.Text("ok"), nil
		},
	})
}

func TestClassifyDefensive(t *testing.T) {
	cases := []struct {
		name    string
		blocked bool
	}{
		// exact offensive tools (case-insensitive)
		{"RawHTTP", true},
		{"rawhttp", true},
		{"RaceHTTP", true},
		{"AuthMatrix", true},
		{"verify_sqli", true},
		{"ad_attack_paths", true},
		{"cloud_attack_paths", true},
		{"register_pivot", true},
		{"browser_sessions", true},
		// pattern-matched (fail closed for new attack-shaped names)
		{"exploit_chain", true},
		{"deploy_payload", true},
		{"ldap_bruteforce", true},
		{"ssrf_probe", true}, // contains _ssrf
		// defensive / dual-use / neutral — must pass
		{"ghidra_attack_surface", false}, // allow-listed despite "attack"
		{"knowledge_lookup", false},
		{"cve_lookup", false},
		{"ingest_ad_surface", false},
		{"ingest_cloud_surface", false},
		{"list_pivots", false},
		{"remove_pivot", false},
		{"code_taint_slice", false},
		{"generate_detections", false},
		{"report_finding", false},
		{"bash", false},
		{"py_exec", false},
		{"mcp__server__tool", false},
	}
	for _, c := range cases {
		got, _ := classifyDefensive(c.name)
		if got != c.blocked {
			t.Errorf("classifyDefensive(%q) = %v, want %v", c.name, got, c.blocked)
		}
	}
}

func TestDefensiveGateBlocksOffensiveWhenActive(t *testing.T) {
	SetDefensiveOnlyMode(true)
	t.Cleanup(ResetDefensiveOnlyMode)

	ran := false
	tool := DefensiveGate(guardPanic(fakeTool("verify_sqli", &ran)))
	res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	if ran {
		t.Fatal("offensive tool handler ran despite defensive-only mode")
	}
	if !res.IsError {
		t.Fatalf("want a refusal result, got %q", res.Flatten())
	}
}

func TestDefensiveGateAllowsDefensiveWhenActive(t *testing.T) {
	SetDefensiveOnlyMode(true)
	t.Cleanup(ResetDefensiveOnlyMode)

	ran := false
	tool := DefensiveGate(guardPanic(fakeTool("cve_lookup", &ran)))
	res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	if !ran || res.IsError {
		t.Fatalf("defensive tool should run: ran=%v IsError=%v %q", ran, res.IsError, res.Flatten())
	}
}

func TestDefensiveGateOffLetsOffensiveRun(t *testing.T) {
	SetDefensiveOnlyMode(false)
	t.Cleanup(ResetDefensiveOnlyMode)

	ran := false
	tool := DefensiveGate(guardPanic(fakeTool("verify_sqli", &ran)))
	if _, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil); err != nil {
		t.Fatalf("transport error: %v", err)
	}
	if !ran {
		t.Fatal("with defensive-only OFF, the offensive tool should run")
	}
}
