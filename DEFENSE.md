# Defensive mode: detection engineering & hardening

This distribution of ARTEX is configured for **defensive** security work. It keeps the
dual-graph evidence engine, the knowledge pack and the analysis tools, and it ships the
offensive, active-attack tooling **disabled by default**. This document describes the two
pieces that make that true: the defensive-only gate, and the `generate_detections` tool.

## 1. Defensive-only mode

### What it does

`ARTEX_DEFENSIVE_ONLY` (default **on**) turns on a fail-closed gate applied at the one place
every agent's tools are assembled — `agent.AugmentTools`, which wraps each tool with
`agent.DefensiveGate`. Because worker wire tools are folded into the base set *before*
`AugmentTools` runs, and every agent type (worker, planner, main, chat) goes through it, the
gate sits on the single path a tool can be invoked from. The planner cannot route around it and
the goal text cannot talk its way past it: an offensive tool refuses before it executes.

### Resolution

```
ARTEX_DEFENSIVE_ONLY unset / anything but an off value   → ON  (fail safe)
ARTEX_DEFENSIVE_ONLY = 0 | false | off | no              → OFF
```

A typo (`flase`, `disable`, `1 `) keeps the gate **on**. See `config.DefensiveOnly`.

### What is disabled (code stays in the tree)

| Capability | Tools |
|---|---|
| Exploit-verification probes | `verify_sqli`, `verify_timing`, `verify_graphql`, `verify_jwt_oidc`, `batch_probe`, `probe_body_contract`, `param_mine` |
| Active HTTP attack | `RawHTTP` (request smuggling / desync / WAF-differential), `RaceHTTP` |
| Authorization bypass / session replay | `AuthMatrix`, `browser_sessions` |
| Attack-path computation (lateral movement) | `ad_attack_paths`, `cloud_attack_paths` |
| Network pivoting | `register_pivot` |

The gate also **fails closed on names it does not know**: any tool whose lower-cased name
contains an offensive token — `exploit`, `payload`, `bruteforce`, `lateral`, `privesc`,
`implant`, `beacon`, `smuggl`, `deserial`, `sqli`, `ssrf`, `xxe`, `xss`, or an
underscore-guarded `rce`/`lfi`/`rfi` — is refused unless it is on the defensive allow-list
(`agent.defensiveAllowNames`). Arming a new attack capability is therefore a deliberate
allow-list edit, not a silent default. See `agent/defensive_gate.go`.

### What stays available

Evidence ingestion and analysis of **your own** material — `ingest_ad_surface`,
`ingest_cloud_surface`, `ingest_openapi_surface`, `ingest_scan_output`, `ingest_bbot`,
`ingest_source_surface`, `ingest_binary_surface`, the `code_*` and `ghidra_*` static-analysis
tools — plus `knowledge_lookup`, `cve_lookup`, findings/reporting, and `generate_detections`.
Note the clean split: *ingesting* a directory export to understand your posture is defensive and
stays; *computing attack paths* across it is offensive and is gated.

`bash` and `py_exec` remain as general execution primitives (defensive analysis needs them).
The gate is a capability switch, **not** a replacement for the scope, egress-proxy and
authorization controls that bound a live engagement — those still apply.

### Turning it off

```bash
ARTEX_DEFENSIVE_ONLY=0 ./artex     # authorized engagement, full offensive toolset
```

Only do this when you are running an authorized assessment against systems you have explicit
permission to test. The gate turning off restores the upstream offensive behaviour unchanged.

## 2. `generate_detections`

A read-only tool (and importable package, `defense`) that turns findings into blue-team output.
It sends nothing; it resolves taxonomy ids against the embedded ATT&CK/CWE pack and emits:

- an **experimental Sigma rule** per finding, tagged `attack.tNNNN` / `cwe.N`, with a stable
  (deterministic) rule id so a SIEM can dedupe across runs, and
- **curated hardening steps** per CWE (OWASP-aligned for the common web/API classes), falling
  back to the CWE's own cited MITRE description plus generic guidance for classes without a
  curated entry — specific where we have advice, cited-and-generic where we do not, never
  invented.

### Input

```json
{
  "findings": [
    {
      "title": "SQL injection in /api/login",
      "severity": "high",
      "cwe": ["CWE-89"],
      "techniques": ["T1190"],
      "component": "auth-service",
      "observable": "POST /api/login error-based payload in username",
      "log_source": "nginx"
    }
  ]
}
```

A single finding may also be given with its fields at the top level.

### Output (abridged)

```yaml
title: SQL injection in /api/login
id: <deterministic-uuid>
status: experimental
description: '... (Draft: tune the selection to your log schema before enabling.)'
references:
    - https://cwe.mitre.org/data/definitions/89.html
    - https://attack.mitre.org/techniques/T1190
author: ARTEX defensive module
tags:
    - attack.t1190
    - cwe.89
logsource:
    product: nginx
detection:
    keywords:
        - POST /api/login error-based payload in username
    condition: keywords
falsepositives:
    - Legitimate use of the affected functionality
    - Authorised security testing
level: high
```

plus a `mitigations` block (parameterised queries, least-privilege DB account, allow-list
validation, …) and an `attack_notes` entry pointing at the technique's own ATT&CK mitigations.

The Sigma rule is a **draft starting point**: tune its selection to your log schema and validate
it before enabling. The tool states this in its own output.

## 3. Knowledge pack attribution

Detections and mitigations are built from the embedded pack under `knowledge/` (MITRE ATT&CK,
CWE, OWASP WSTG). Those sources keep their own licenses — see `knowledge/NOTICE` and
`knowledge/licenses`. The pack is a small attributed taxonomy, not a training corpus.
