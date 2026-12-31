package defense

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/knowledge"
	"gopkg.in/yaml.v3"
)

func TestBuildPlanSQLi(t *testing.T) {
	pack, err := knowledge.Default()
	if err != nil {
		t.Fatalf("load knowledge pack: %v", err)
	}
	plan, err := BuildPlan(pack, []Finding{{
		Title:      "SQL injection in /api/login",
		Severity:   SeverityHigh,
		CWE:        []string{"CWE-89"},
		Techniques: []string{"T1190"},
		Component:  "auth-service",
		Observable: "POST /api/login error-based payload in username",
		LogSource:  "nginx",
	}})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.Detections) != 1 {
		t.Fatalf("want 1 detection, got %d", len(plan.Detections))
	}
	if len(plan.Mitigations) != 1 || !plan.Mitigations[0].Curated {
		t.Fatalf("want 1 curated mitigation, got %+v", plan.Mitigations)
	}

	// The rendered Sigma must parse and carry the expected taxonomy + level.
	var rule map[string]any
	if err := yaml.Unmarshal([]byte(plan.Detections[0].YAML), &rule); err != nil {
		t.Fatalf("sigma YAML does not parse: %v\n%s", err, plan.Detections[0].YAML)
	}
	if rule["level"] != "high" {
		t.Errorf("sigma level = %v, want high", rule["level"])
	}
	tags, _ := rule["tags"].([]any)
	var haveAttack, haveCWE bool
	for _, tg := range tags {
		s, _ := tg.(string)
		if s == "attack.t1190" {
			haveAttack = true
		}
		if s == "cwe.89" {
			haveCWE = true
		}
	}
	if !haveAttack || !haveCWE {
		t.Errorf("tags missing attack.t1190/cwe.89: %v", tags)
	}
	if rule["id"] == nil || rule["id"] == "" {
		t.Error("rule id must be set")
	}
	// ATT&CK note should be present and cite the technique.
	if len(plan.Notes) == 0 || !strings.Contains(strings.Join(plan.Notes, " "), "T1190") {
		t.Errorf("expected an ATT&CK note citing T1190, got %v", plan.Notes)
	}
}

func TestBuildPlanUnknownCWEFallsBackGeneric(t *testing.T) {
	pack, _ := knowledge.Default()
	plan, err := BuildPlan(pack, []Finding{{
		Title:    "Odd behaviour",
		Severity: SeverityLow,
		CWE:      []string{"CWE-9999999"}, // not in the pack
	}})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.Mitigations) != 1 {
		t.Fatalf("want 1 mitigation, got %d", len(plan.Mitigations))
	}
	if plan.Mitigations[0].Curated {
		t.Error("unknown CWE should use the generic (non-curated) fallback")
	}
	if len(plan.Mitigations[0].Guidance) == 0 {
		t.Error("fallback mitigation must still carry generic guidance")
	}
}

func TestBuildPlanDeterministicRuleID(t *testing.T) {
	f := []Finding{{Title: "SSRF in webhook fetch", CWE: []string{"CWE-918"}, Techniques: []string{"T1190"}}}
	p1, err := BuildPlan(nil, f)
	if err != nil {
		t.Fatalf("BuildPlan 1: %v", err)
	}
	p2, err := BuildPlan(nil, f)
	if err != nil {
		t.Fatalf("BuildPlan 2: %v", err)
	}
	if p1.Detections[0].Rule.ID != p2.Detections[0].Rule.ID {
		t.Errorf("rule id not deterministic: %q vs %q", p1.Detections[0].Rule.ID, p2.Detections[0].Rule.ID)
	}
}

func TestBuildPlanEmpty(t *testing.T) {
	if _, err := BuildPlan(nil, nil); err == nil {
		t.Fatal("expected an error for no findings")
	}
}

func TestBuildPlanNilPackStillWorks(t *testing.T) {
	plan, err := BuildPlan(nil, []Finding{{Title: "XSS", CWE: []string{"CWE-79"}, Observable: "reflected <script> in q param"}})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.Detections) != 1 || !plan.Mitigations[0].Curated {
		t.Fatalf("nil pack should still produce a curated CWE-79 mitigation and a detection")
	}
}
