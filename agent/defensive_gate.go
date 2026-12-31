package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/config"
	actool "github.com/Autumn-27/norma/tool"
)

// Defensive-only mode disables the weaponized, active-attack tools at the single
// dispatch choke point (AugmentTools), so neither the planner nor a worker can
// reach them, whatever the goal text says. The gate fails closed: a tool is
// allowed only when it is on the defensive allow-list or is not attack-shaped;
// anything whose name matches a known offensive capability — or a new tool whose
// name looks like one — is refused. The tools' code stays in the tree; it simply
// does not execute while this build runs in its default, defensive configuration.
//
// This is deliberately a capability switch, not a substitute for the scope,
// egress and authorization controls that already bound a live engagement. It
// removes the turnkey offensive tools and attack-path planning; it does not try
// to make a general execution primitive (bash, py_exec) incapable of misuse.

var defensiveOverride atomic.Int32 // 0=config, 1=force off, 2=force on

// SetDefensiveOnlyMode forces defensive-only on or off, overriding the
// ARTEX_DEFENSIVE_ONLY environment variable. For tests and explicit wiring.
func SetDefensiveOnlyMode(on bool) {
	if on {
		defensiveOverride.Store(2)
	} else {
		defensiveOverride.Store(1)
	}
}

// ResetDefensiveOnlyMode restores environment-based resolution.
func ResetDefensiveOnlyMode() { defensiveOverride.Store(0) }

// DefensiveOnlyActive reports whether the gate is currently enforcing.
func DefensiveOnlyActive() bool {
	switch defensiveOverride.Load() {
	case 1:
		return false
	case 2:
		return true
	default:
		return config.DefensiveOnly()
	}
}

// offensiveToolNames are the tools whose whole purpose is to act on a target:
// send exploit/attack traffic, compute lateral-movement paths, or open a tunnel
// into a target network. Matched case-insensitively against the tool's Name().
var offensiveToolNames = map[string]bool{
	// Active HTTP attack / exploit-verification probes (wiretools.go, probe_*.go).
	"rawhttp":             true, // raw request crafting incl. smuggling / desync / WAF differential
	"racehttp":            true, // race-condition exploitation
	"authmatrix":          true, // authorization-bypass matrix (replays as other identities)
	"verify_sqli":         true,
	"verify_timing":       true,
	"verify_graphql":      true,
	"verify_jwt_oidc":     true,
	"batch_probe":         true,
	"probe_body_contract": true,
	"param_mine":          true,
	"browser_sessions":    true, // replays captured session tokens

	// Attack-path computation (lateral movement planning).
	"ad_attack_paths":    true, // Active Directory attack-path computation
	"cloud_attack_paths": true, // cloud attack-path computation

	// Network pivoting (establishes a tunnel into a target network).
	"register_pivot": true,
}

// offensiveNamePatterns fail the gate closed: any tool whose lower-cased name
// contains one of these is treated as offensive unless it is explicitly on the
// defensive allow-list. This catches offensive tools added after this file was
// written, so arming a new attack capability is a deliberate allow-list edit
// rather than a silent default.
var offensiveNamePatterns = []string{
	"exploit", "payload", "bruteforce", "brute_force",
	"lateral", "privesc", "implant", "beacon",
	"smuggl", "deserial",
	// Distinctive attack-class tokens: no benign tool name in the registry
	// contains these, so match them anywhere in the name.
	"sqli", "ssrf", "xxe", "xss",
	// Short tokens that collide with ordinary words ("rce" in "source") stay
	// underscore-guarded so they match a capability name, not a substring.
	"_rce", "rce_", "_lfi", "lfi_", "_rfi", "rfi_",
}

// defensiveAllowNames always pass, even if a substring would match an offensive
// pattern. These are the analysis, ingestion, knowledge, reporting and
// orchestration tools that defensive detection-and-hardening work is built on.
// ghidra_attack_surface is here on purpose: it maps a binary's attack surface
// for hardening and contains the substring "attack".
var defensiveAllowNames = map[string]bool{
	"ghidra_attack_surface": true, // static binary attack-surface mapping (hardening)
	"generate_detections":   true, // this build's defensive output tool
}

// classifyDefensive decides whether a tool is blocked in defensive-only mode and
// returns a short reason for the refusal / audit line.
func classifyDefensive(name string) (blocked bool, reason string) {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || defensiveAllowNames[n] {
		return false, ""
	}
	if offensiveToolNames[n] {
		return true, "active-attack tool"
	}
	for _, p := range offensiveNamePatterns {
		if strings.Contains(n, p) {
			return true, fmt.Sprintf("name matches offensive capability pattern %q", p)
		}
	}
	return false, ""
}

// DefensiveGate wraps a tool so that, in defensive-only mode, an offensive tool
// refuses to run before doing any work. Applied as the outermost wrapper in
// AugmentTools, so it sits on the one path every agent's tools pass through.
func DefensiveGate(t actool.CoreTool) actool.CoreTool { return &defensiveGatedTool{CoreTool: t} }

type defensiveGatedTool struct{ actool.CoreTool }

// AcceptsRawInput forwards the wrapped tool's opt-out of the harness schema
// check, exactly as guardedTool does: this wrapper is what the harness sees, so
// the embedded interface alone would hide the opt-out from its type assertion.
func (d *defensiveGatedTool) AcceptsRawInput() bool {
	r, ok := d.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (d *defensiveGatedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if DefensiveOnlyActive() {
		if blocked, reason := classifyDefensive(d.Name()); blocked {
			slog.Warn(fmt.Sprintf("[defensive] refused offensive tool %q (%s)", d.Name(), reason))
			return actool.Errorf(fmt.Sprintf(
				"%s is disabled in defensive-only mode (%s): this build is configured for detection and hardening, not active exploitation. "+
					"The tool's code remains for reference. An operator running an authorized engagement can set ARTEX_DEFENSIVE_ONLY=0 to re-enable the offensive toolset. "+
					"For defensive work, record what you observed with record_fact / report_finding and turn it into detections and mitigations with generate_detections.",
				d.Name(), reason)), nil
		}
	}
	return d.CoreTool.Call(ctx, in, tc)
}
