#!/usr/bin/env python3
"""Python runner and input validator for sec-owasp-top10-code-audit."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "152",
  "slug": "sec-owasp-top10-code-audit",
  "title": "Practical OWASP Top 10 Application Security Code Audit",
  "description": "Performs a systematic source-code security audit aligned with the OWASP Top 10 (2021) to uncover broken access control, injection, cryptographic failures, SSRF, and insecure design patterns.",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Repository Access & Stack",
      "detail": "Language, framework, package manifests, and entry-point routing files."
    },
    {
      "field": "Audit Scope",
      "detail": "Target modules, API endpoints, or recent commit range to inspect."
    },
    {
      "field": "Auth & Role Matrix",
      "detail": "Expected permissions per user role and tenant isolation model."
    },
    {
      "field": "SAST / Scanner Output",
      "detail": "Optional Semgrep, CodeQL, or Bandit findings to triage alongside manual review."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Map Attack Surface and Untrusted Sources",
      "actions": [
        "Locate all route definitions, GraphQL resolvers, WebSocket handlers, and background job consumers.",
        "Identify every untrusted input source: query params, JSON bodies, headers, cookies, uploaded files, and webhook payloads."
      ]
    },
    {
      "stepTitle": "Audit Access Control and Session Handling (A01, A07)",
      "actions": [
        "Verify every protected route enforces both authentication and object-level/function-level authorization.",
        "Check session cookie flags (HttpOnly, Secure, SameSite), token expiration, and password hashing algorithms (Argon2id or bcrypt)."
      ]
    },
    {
      "stepTitle": "Trace Injection and Deserialization Sinks (A03, A08)",
      "actions": [
        "Search for raw SQL concatenation, shell execution (exec/spawn), template injection, and unsafe XML/YAML/pickle deserialization.",
        "Confirm parameterized queries, strict allowlists, and context-aware output encoding are used consistently."
      ]
    },
    {
      "stepTitle": "Inspect Crypto, Config, and SSRF Controls (A02, A05, A10)",
      "actions": [
        "Check for hardcoded secrets, weak algorithms (MD5, SHA1, ECB mode), and disabled TLS certificate verification.",
        "Audit outbound HTTP clients for SSRF protections, verbose stack traces in error responses, and overly permissive CORS."
      ]
    },
    {
      "stepTitle": "Document Findings and Remediation Patches",
      "actions": [
        "Record each verified vulnerability with exact file path, line range, OWASP category, severity, and reproduction steps.",
        "Provide minimal, idiomatic code patches and regression tests that fail on the vulnerable behavior."
      ]
    }
  ],
  "rules": [
    "Source-to-Sink Rule: Untrusted input must pass through strict type/schema validation and contextual sanitization before reaching any SQL, OS, HTML, or URL sink.",
    "Fail-Closed Default: Authorization middleware and input validators must deny access when configuration, claims, or policies are missing or malformed.",
    "Severity Classification: Use CVSS v3.1 base metrics (Attack Vector, Privileges Required, Impact) to rank remediation order."
  ],
  "pitfalls": [
    "Relying solely on regex-based SAST rules without tracing cross-file middleware and data-flow context.",
    "Checking authentication at the router level while missing tenant/ownership checks inside service methods.",
    "Using blocklists for XSS or SQLi filtering instead of parameterized APIs and context-aware encoding."
  ],
  "checklist": [
    "Prioritized Vulnerability Report mapped to OWASP Top 10 (2021) categories with file/line references.",
    "Remediation code diffs for all Critical and High findings.",
    "Regression test cases covering each fixed vulnerability class.",
    "Clean re-scan output from SAST tooling confirming zero remaining Critical/High issues."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
