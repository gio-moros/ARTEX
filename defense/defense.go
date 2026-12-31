// Package defense turns findings — what an assessment observed, mapped to the
// ATT&CK/CWE taxonomy — into defensive artifacts: Sigma detection-rule drafts
// and hardening/mitigation guidance. It is the detection-and-hardening half of
// this ARTEX distribution: it consumes evidence and emits blue-team output, and
// it performs no network or target action of its own.
//
// It depends only on the embedded knowledge pack, so the core logic is pure and
// unit-testable without a database or a live task.
package defense

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/knowledge"
)

// Severity is a finding severity; it maps to a Sigma level.
type Severity string

const (
	SeverityInfo     Severity = "informational"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

func normaliseSeverity(s Severity) Severity {
	switch strings.ToLower(strings.TrimSpace(string(s))) {
	case "critical", "crit":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium", "med", "moderate":
		return SeverityMedium
	case "low":
		return SeverityLow
	case "informational", "info", "none":
		return SeverityInfo
	default:
		return SeverityMedium
	}
}

// Finding is the defensive input: what was observed on the defender's own
// system, mapped to taxonomy ids. CWE and Techniques are the hooks the module
// uses to look up names/URLs and curated mitigations.
type Finding struct {
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Severity    Severity `json:"severity,omitempty"`
	CWE         []string `json:"cwe,omitempty"`        // e.g. ["CWE-89"]
	Techniques  []string `json:"techniques,omitempty"` // ATT&CK ids, e.g. ["T1190"]
	Component   string   `json:"component,omitempty"`  // affected asset/component
	Observable  string   `json:"observable,omitempty"` // the log/traffic signal that evidences it
	LogSource   string   `json:"log_source,omitempty"` // product/service hint for the detection
	References  []string `json:"references,omitempty"`
}

// Detection pairs a Sigma rule with its rendered YAML.
type Detection struct {
	FindingTitle string    `json:"finding_title"`
	Rule         SigmaRule `json:"rule"`
	YAML         string    `json:"sigma_yaml"`
}

// Plan is the full defensive output for a set of findings.
type Plan struct {
	Findings    int          `json:"findings"`
	Detections  []Detection  `json:"detections"`
	Mitigations []Mitigation `json:"mitigations"`
	Notes       []string     `json:"attack_notes,omitempty"`
	Summary     string       `json:"summary"`
	Sources     []string     `json:"knowledge_sources,omitempty"`
}

// BuildPlan produces detections and mitigations for the given findings. pack may
// be nil, in which case names/URLs are omitted and only names supplied on the
// findings are used (curated CWE guidance still applies by id).
func BuildPlan(pack *knowledge.Pack, findings []Finding) (*Plan, error) {
	if len(findings) == 0 {
		return nil, fmt.Errorf("no findings supplied")
	}
	now := time.Now().UTC()
	plan := &Plan{Findings: len(findings)}
	mitIndex := map[string]Mitigation{}
	var notes []string

	for _, f := range findings {
		refs := append([]string{}, f.References...)

		for _, c := range f.CWE {
			lookupID := strings.ToUpper(strings.TrimSpace(c))
			if lookupID == "" {
				continue
			}
			canonical := knowledge.CanonicalCWE(c)
			id := firstNonEmpty(canonical, lookupID)
			var name, url, desc string
			if pack != nil {
				if e, ok := pack.Entry("cwe", id); ok {
					name, url, desc = e.Name, e.URL, e.Description
				}
			}
			if url != "" {
				refs = append(refs, url)
			}
			if _, done := mitIndex[id]; !done {
				mitIndex[id] = mitigationForCWE(id, name, url, desc)
			}
		}

		for _, tcode := range f.Techniques {
			tid := strings.ToUpper(strings.TrimSpace(tcode))
			if tid == "" {
				continue
			}
			var name, cat, url string
			if pack != nil {
				if e, ok := pack.Entry("attack", tid); ok {
					name, url = e.Name, e.URL
					if len(e.Category) > 0 {
						cat = e.Category[0]
					}
				}
			}
			notes = append(notes, attackMitigationNote(tid, name, cat, url))
			if url != "" {
				refs = append(refs, url)
			}
		}

		ff := f
		ff.References = dedupe(refs)
		rule := newSigmaRule(ff, taxonomyTags(f), now)
		y, err := rule.YAML()
		if err != nil {
			return nil, err
		}
		plan.Detections = append(plan.Detections, Detection{
			FindingTitle: strings.TrimSpace(ff.Title),
			Rule:         rule,
			YAML:         y,
		})
	}

	keys := make([]string, 0, len(mitIndex))
	for k := range mitIndex {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		plan.Mitigations = append(plan.Mitigations, mitIndex[k])
	}

	plan.Notes = dedupe(notes)
	plan.Sources = packSources(pack)
	plan.Summary = summarise(plan)
	return plan, nil
}

// taxonomyTags renders Sigma tags for a finding: attack.tNNNN and cwe.N.
func taxonomyTags(f Finding) []string {
	var tags []string
	for _, t := range f.Techniques {
		if id := strings.ToLower(strings.TrimSpace(t)); id != "" {
			tags = append(tags, "attack."+id)
		}
	}
	for _, c := range f.CWE {
		num := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CWE-")
		if num != "" {
			tags = append(tags, "cwe."+strings.ToLower(num))
		}
	}
	return dedupe(tags)
}

func packSources(pack *knowledge.Pack) []string {
	if pack == nil {
		return nil
	}
	var out []string
	for _, name := range pack.SourceNames() {
		if info, ok := pack.SourceInfo(name); ok {
			label := info.Title
			if info.License != "" {
				label += " (" + info.License + ")"
			}
			out = append(out, label)
		}
	}
	return out
}

func summarise(p *Plan) string {
	return fmt.Sprintf(
		"Generated %d Sigma detection draft(s) and %d mitigation group(s) from %d finding(s). "+
			"Detections are experimental starting points — tune each selection to your own log schema and validate before enabling.",
		len(p.Detections), len(p.Mitigations), p.Findings)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
