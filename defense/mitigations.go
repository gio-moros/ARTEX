package defense

import "strings"

// cweHardening holds concrete, standard hardening steps for the CWE classes that
// show up most often in web and API findings. The steps are defence-side and
// OWASP-aligned. For any CWE not listed here, BuildPlan falls back to the CWE's
// own MITRE description and page (from the embedded knowledge pack) plus generic
// guidance, so the output is specific where we have curated advice and cited +
// generic where we do not — never invented.
var cweHardening = map[string][]string{
	"CWE-89": { // SQL Injection
		"Use parameterised queries / prepared statements for every database call; never build SQL by string concatenation.",
		"Prefer an ORM or query builder that binds parameters by default.",
		"Run the application's database account with least privilege (no DDL, no access to unrelated tables).",
		"Validate and canonicalise input against allow-lists; treat a WAF rule as defence-in-depth, not the fix.",
	},
	"CWE-79": { // Cross-site Scripting
		"Apply context-aware output encoding (HTML, attribute, JS, URL) at the point of output.",
		"Enable the framework's auto-escaping and avoid raw/unescaped sinks.",
		"Deploy a strict Content-Security-Policy that disallows inline script.",
		"Sanitise rich input with a vetted library; set HttpOnly on session cookies.",
	},
	"CWE-78": { // OS Command Injection
		"Avoid invoking a shell; call programs directly with an argument array (no shell interpolation).",
		"Allow-list the permitted commands and arguments; reject everything else.",
		"Run the worker process with least privilege and a restricted environment.",
	},
	"CWE-22": { // Path Traversal
		"Canonicalise the resolved path and verify it stays within the intended base directory before any file access.",
		"Reject '..', absolute paths and encoded separators; map user input to an internal identifier instead of a raw path.",
		"Run with least-privilege filesystem permissions.",
	},
	"CWE-918": { // SSRF
		"Allow-list the egress destinations the service may reach; deny by default.",
		"Block requests to link-local, loopback and cloud metadata ranges (e.g. 169.254.169.254).",
		"Resolve the hostname once, pin the connection to that address, and refuse redirects to internal targets.",
		"Segment the network so the service cannot reach internal control planes.",
	},
	"CWE-287": { // Improper Authentication
		"Enforce multi-factor authentication for sensitive access.",
		"Use strong, server-side session management with rotation on privilege change.",
		"Rate-limit and lock out credential-stuffing attempts; verify authentication on every request.",
	},
	"CWE-306": { // Missing Authentication for Critical Function
		"Require authentication on every sensitive endpoint; default-deny unauthenticated access.",
		"Cover internal, admin and automation endpoints, not just the public UI.",
	},
	// Authorization: Improper (285), IDOR (639), Incorrect (863).
	"CWE-285": authzHardening,
	"CWE-639": authzHardening,
	"CWE-863": authzHardening,
	"CWE-502": { // Deserialization of Untrusted Data
		"Do not deserialise untrusted data with native/binary deserialisers.",
		"Use a data-only format (JSON) parsed against a strict schema; allow-list permitted types.",
		"Integrity-check serialized blobs that must cross a trust boundary.",
	},
	"CWE-611": { // XXE
		"Disable external entity and DTD processing in the XML parser.",
		"Prefer a hardened parser configuration or a non-XML format where possible.",
	},
	"CWE-352": { // CSRF
		"Require an anti-CSRF token on every state-changing request.",
		"Set SameSite=Lax or Strict on session cookies and verify the Origin/Referer header.",
	},
	"CWE-94": { // Code Injection
		"Remove dynamic code evaluation of untrusted input (eval and equivalents).",
		"If dynamic behaviour is required, sandbox it and allow-list the operations permitted.",
	},
	"CWE-798": { // Use of Hard-coded Credentials
		"Move secrets to a secret manager or vault; never commit them to source or images.",
		"Rotate any credential that has been in source control and audit its use.",
	},
	"CWE-327": { // Broken/Risky Crypto
		"Use vetted algorithms and modes (e.g. AES-GCM, SHA-256+); drop MD5/SHA-1/DES/ECB.",
		"Use TLS 1.2+ with modern cipher suites and manage keys with proper rotation.",
	},
	"CWE-200": { // Information Exposure
		"Return generic error messages; strip stack traces and internal detail from production responses.",
		"Review responses and headers for data that is not needed by the client.",
	},
	"CWE-434": { // Unrestricted Upload of File with Dangerous Type
		"Validate upload type by content, not just extension; store outside the web root.",
		"Rename on store, scan for malware, and serve with a non-executable content type.",
	},
}

// authzHardening is shared by the broken-authorization CWE classes (285/639/863).
var authzHardening = []string{
	"Enforce object-level authorisation server-side on every request; never trust a client-supplied identifier.",
	"Default-deny and check the authenticated principal against the resource owner.",
	"Use indirect, per-session object references where practical.",
}

// genericHardening is the fallback when a CWE is not in cweHardening. It is
// deliberately generic and paired with the CWE's own cited page.
var genericHardening = []string{
	"Validate and canonicalise all untrusted input against an allow-list at the trust boundary.",
	"Apply least privilege to the affected component and default-deny access.",
	"Encode or escape data for the context it flows into, and add logging that would surface exploitation.",
}

// Mitigation is hardening guidance for one CWE (or for a finding with no CWE).
type Mitigation struct {
	CWE        string   `json:"cwe,omitempty"`
	Title      string   `json:"title"`
	Guidance   []string `json:"guidance"`
	Curated    bool     `json:"curated"` // true when steps come from the curated map, not the generic fallback
	References []string `json:"references,omitempty"`
}

// mitigationForCWE returns curated steps when known, otherwise generic steps,
// and marks which was used. name/url/desc come from the knowledge pack lookup.
func mitigationForCWE(cwe, name, url, desc string) Mitigation {
	id := strings.ToUpper(strings.TrimSpace(cwe))
	title := id
	if name != "" {
		title = id + ": " + name
	}
	m := Mitigation{CWE: id, Title: title}
	if url != "" {
		m.References = []string{url}
	}
	if steps, ok := cweHardening[id]; ok {
		m.Guidance = append([]string{}, steps...)
		m.Curated = true
		return m
	}
	// Fallback: cite the CWE description (if any) then generic steps.
	if desc != "" {
		m.Guidance = append(m.Guidance, "Per MITRE: "+sanitiseScalar(desc))
	}
	m.Guidance = append(m.Guidance, genericHardening...)
	return m
}

// attackMitigationNote builds a short, cited defensive note for an ATT&CK
// technique from its tactic category and page. It does not invent control IDs;
// it points the defender at the technique's own mitigations.
func attackMitigationNote(id, name, category, url string) string {
	var b strings.Builder
	b.WriteString("ATT&CK ")
	b.WriteString(strings.ToUpper(strings.TrimSpace(id)))
	if name != "" {
		b.WriteString(" (" + name + ")")
	}
	if category != "" {
		b.WriteString(" — tactic: " + category)
	}
	b.WriteString(". Review the technique's listed mitigations and detections")
	if url != "" {
		b.WriteString(" at " + url)
	}
	b.WriteString(".")
	return b.String()
}
