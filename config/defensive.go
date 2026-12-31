package config

import (
	"os"
	"strings"
)

// DefensiveOnly reports whether this instance runs in defensive-only mode.
//
// This distribution of ARTEX is configured for defensive work — detection
// engineering and hardening guidance built from recorded findings and the
// embedded ATT&CK/CWE knowledge pack. In defensive-only mode the weaponized,
// active-attack tools (exploit verification probes, raw/race HTTP, auth-bypass
// matrix, Active Directory and cloud attack-path computation, network pivoting)
// refuse to execute. Their code stays in the tree for reference and audit; the
// gate simply fails closed at dispatch time (see agent.DefensiveGate).
//
// It is ON by default. An operator running an authorized engagement that needs
// the full offensive toolset sets ARTEX_DEFENSIVE_ONLY to one of
// 0 / false / off / no to turn it off. Any other value (including unset) keeps
// defensive-only mode on, so a typo fails safe rather than silently arming the
// attack tools.
func DefensiveOnly() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_DEFENSIVE_ONLY"))) {
	case "0", "false", "off", "no":
		return false
	default:
		return true
	}
}
