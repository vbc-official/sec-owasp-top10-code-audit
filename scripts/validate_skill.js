#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const SKILL_SPEC = {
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
};

function buildTemplate() {
  const tpl = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    tpl[item.field] = "";
  }
  return tpl;
}

function validateInput(payload) {
  const present = [];
  const missing = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const val = payload[item.field];
    if (val === undefined || val === null || String(val).trim() === "") missing.push(item.field);
    else present.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const score = total > 0 ? Math.round((present.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missing.length === 0, readinessPercent: score, presentFields: present, missingFields: missing };
}

function main() {
  const args = process.argv.slice(2);
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const target = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(target, JSON.stringify(buildTemplate(), null, 2) + "\n", "utf8");
    console.log("Created template:", target);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const result = validateInput(JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")));
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  if (args.includes("--checklist")) {
    SKILL_SPEC.checklist.forEach((item, i) => console.log(`${i + 1}. [ ] ${item}`));
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    requiredFields: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (require.main === module) {
  main();
}

module.exports = { SKILL_SPEC, buildTemplate, validateInput };
