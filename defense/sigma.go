package defense

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

// sigmaNamespace is a fixed namespace so a given finding always yields the same
// rule UUID (v5). Detection rules are regenerated often; a stable id lets a SIEM
// deduplicate and track versions instead of accruing a new rule each run.
var sigmaNamespace = uuid.MustParse("6f2d4c9a-0b7e-5a1d-9c3f-0a1b2c3d4e5f")

// SigmaLogSource is the Sigma logsource block: at least one field should be set.
type SigmaLogSource struct {
	Category string `yaml:"category,omitempty"`
	Product  string `yaml:"product,omitempty"`
	Service  string `yaml:"service,omitempty"`
}

// SigmaRule is a Sigma detection rule (https://sigmahq.io). It serialises to the
// standard Sigma YAML shape. The generated rule is an experimental DRAFT: a
// starting point a detection engineer tunes against their own log schema, not a
// production rule.
type SigmaRule struct {
	Title          string         `yaml:"title"`
	ID             string         `yaml:"id"`
	Status         string         `yaml:"status"`
	Description    string         `yaml:"description"`
	References     []string       `yaml:"references,omitempty"`
	Author         string         `yaml:"author"`
	Date           string         `yaml:"date"`
	Tags           []string       `yaml:"tags,omitempty"`
	LogSource      SigmaLogSource `yaml:"logsource"`
	Detection      map[string]any `yaml:"detection"`
	FalsePositives []string       `yaml:"falsepositives,omitempty"`
	Level          string         `yaml:"level"`
}

// YAML renders the rule as Sigma YAML.
func (r SigmaRule) YAML() (string, error) {
	b, err := yaml.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("render sigma rule: %w", err)
	}
	return string(b), nil
}

// newSigmaRule builds a draft rule from a finding and its taxonomy tags.
func newSigmaRule(f Finding, tags []string, now time.Time) SigmaRule {
	title := strings.TrimSpace(f.Title)
	if title == "" {
		title = "Possible attack activity"
	}

	// Deterministic id from the stable identity of the finding.
	seed := strings.ToLower(title + "|" + strings.Join(f.CWE, ",") + "|" + strings.Join(f.Techniques, ","))
	id := uuid.NewSHA1(sigmaNamespace, []byte(seed)).String()

	ls := SigmaLogSource{}
	if p := strings.TrimSpace(f.LogSource); p != "" {
		ls.Product = sanitiseScalar(p)
	} else {
		ls.Category = "application"
	}

	// A keyword draft: the observable string(s) a reviewer refines into fielded
	// matches. Honest about being a starting point, and valid Sigma as-is.
	keywords := splitObservables(f.Observable)
	if len(keywords) == 0 {
		keywords = []string{sanitiseScalar(title)}
	}
	detection := map[string]any{
		"keywords":  keywords,
		"condition": "keywords",
	}

	desc := strings.TrimSpace(f.Description)
	if desc == "" {
		desc = "Draft detection for " + title + ". Tune the selection to your log schema before enabling."
	} else {
		desc = desc + " (Draft: tune the selection to your log schema before enabling.)"
	}

	refs := append([]string{}, f.References...)

	return SigmaRule{
		Title:          title,
		ID:             id,
		Status:         "experimental",
		Description:    desc,
		References:     dedupe(refs),
		Author:         "ARTEX defensive module",
		Date:           now.Format("2006/01/02"),
		Tags:           tags,
		LogSource:      ls,
		Detection:      detection,
		FalsePositives: []string{"Legitimate use of the affected functionality", "Authorised security testing"},
		Level:          sigmaLevel(f.Severity),
	}
}

// sigmaLevel maps a finding severity to a Sigma level.
func sigmaLevel(s Severity) string {
	switch normaliseSeverity(s) {
	case SeverityCritical:
		return "critical"
	case SeverityHigh:
		return "high"
	case SeverityMedium:
		return "medium"
	case SeverityLow:
		return "low"
	default:
		return "medium"
	}
}

// splitObservables turns a free-text observable into a list of search strings,
// one per non-empty line, trimmed and sanitised.
func splitObservables(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if v := sanitiseScalar(line); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// sanitiseScalar trims and collapses a value so it is safe and readable as a
// YAML scalar (yaml.v3 handles quoting; this just normalises whitespace).
func sanitiseScalar(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
