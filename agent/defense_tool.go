package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/defense"
	"github.com/Autumn-27/artex/knowledge"
	actool "github.com/Autumn-27/norma/tool"
)

// generateDetections is the defensive output tool: it turns findings (CWE +
// ATT&CK + an observable) into Sigma detection-rule drafts and hardening
// guidance from the embedded knowledge pack. It is read-only and performs no
// network or target action — it is always available, including in defensive-only
// mode, and is how a run converts what it recorded into blue-team artifacts.
func (t *ToolSet) generateDetections() actool.CoreTool {
	findingSchema := obj(map[string]any{
		"title":       str("short name of the finding / observed activity"),
		"description": str("what was observed, in defender terms"),
		"severity":    str("informational | low | medium | high | critical (default medium)"),
		"cwe":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "CWE ids, e.g. [\"CWE-89\"]"},
		"techniques":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "ATT&CK technique ids, e.g. [\"T1190\"]"},
		"component":   str("affected component or asset on your own system"),
		"observable":  str("the log line / request signal that evidences it (one per line); becomes the detection's keyword selection"),
		"log_source":  str("product/service hint for the Sigma logsource, e.g. nginx, okta, cloudtrail"),
		"references":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "supporting URLs"},
	}, "title")

	return readTool("generate_detections",
		"Turn findings into DEFENSIVE output: Sigma detection-rule drafts and CWE/ATT&CK-based hardening guidance. "+
			"Pass a `findings` array (or a single finding's fields at the top level). For each finding, give what you observed and any CWE/ATT&CK ids; "+
			"the tool resolves them against the embedded ATT&CK/CWE pack, emits an experimental Sigma rule per finding (tune the selection to your log schema before enabling), "+
			"and curated hardening steps per CWE. Read-only; sends nothing. This is the primary tool for this defensive build.",
		obj(map[string]any{
			"findings": map[string]any{"type": "array", "items": findingSchema, "description": "one or more findings to convert"},
			// convenience: a single finding may be given at the top level instead
			"title":       str("single-finding convenience: short name"),
			"description": str("single-finding convenience: what was observed"),
			"severity":    str("single-finding convenience: severity"),
			"cwe":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "single-finding convenience: CWE ids"},
			"techniques":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "single-finding convenience: ATT&CK ids"},
			"component":   str("single-finding convenience: affected component"),
			"observable":  str("single-finding convenience: evidencing log/request signal"),
			"log_source":  str("single-finding convenience: logsource hint"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Findings []defense.Finding `json:"findings"`
				defense.Finding
			}
			if len(in) > 0 {
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf("invalid input: " + err.Error()), nil
				}
			}
			findings := a.Findings
			if len(findings) == 0 && strings.TrimSpace(a.Finding.Title) != "" {
				findings = []defense.Finding{a.Finding}
			}
			if len(findings) == 0 {
				return actool.Errorf("generate_detections needs at least one finding: pass a `findings` array or a single finding's `title` (plus cwe/techniques/observable)."), nil
			}
			pack, _ := knowledge.Default() // nil pack still yields curated CWE guidance
			plan, err := defense.BuildPlan(pack, findings)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(plan)
		})
}
