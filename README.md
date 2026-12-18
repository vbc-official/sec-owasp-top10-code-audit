# Practical OWASP Top 10 Application Security Code Audit (Kiểm toán bảo mật mã nguồn thực chiến theo OWASP Top 10)

> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-owasp-top10-code-audit` | **License:** MIT

- **EN:** Performs a systematic source-code security audit aligned with the OWASP Top 10 (2021) to uncover broken access control, injection, cryptographic failures, SSRF, and insecure design patterns.
- **VI:** **Kiểm toán bảo mật mã nguồn thực chiến theo OWASP Top 10** - Rà soát mã nguồn có hệ thống theo OWASP Top 10 (2021) nhằm phát hiện lỗi kiểm soát truy cập, injection, sai sót mật mã học, SSRF và thiết kế thiếu an toàn.

---

## 1. Overview & Core Capabilities / Tổng quan & Chức năng

This bilingual SEO skill equips AI agents and practitioners with a complete, repeatable execution workflow for **Practical OWASP Top 10 Application Security Code Audit** (**Kiểm toán bảo mật mã nguồn thực chiến theo OWASP Top 10**):
1. **Input Schema Enforcement / Kiểm tra đầu vào:** Validates 4 required input fields before execution begins.
2. **Structured 5-Step Workflow / Quy trình 5 bước chuẩn:** Guides execution from discovery and standards checks through final deliverable generation.
3. **Guardrails & Quality Gate / Kiểm soát chất lượng:** Enforces domain rules, highlights common failure modes, and provides a 4-item verification checklist.

## 2. When to Use & Sample Prompts / Khi nào sử dụng & Câu lệnh mẫu

- Auditing a web application, REST/GraphQL API, or backend service prior to production release or external penetration test.
- Reviewing high-risk pull requests touching authentication, database queries, file handling, or third-party integrations.
- Investigating recurring security findings to identify systemic anti-patterns across a codebase.

**Sample Prompts (EN / VI):**
- *"Use `sec-owasp-top10-code-audit` to execute Practical OWASP Top 10 Application Security Code Audit for my current project."*
- *"Áp dụng skill `sec-owasp-top10-code-audit` (Kiểm toán bảo mật mã nguồn thực chiến theo OWASP Top 10) cho dự án hiện tại và xuất checklist nghiệm thu."*
- *"Generate the required input template and verification checklist for Practical OWASP Top 10 Application Security Code Audit."*

## 3. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn

- Combine automated static analysis (SAST) with targeted manual code review along attacker-controlled data flows (sources to sinks).
- Focus on high-impact OWASP Top 10 categories: A01 Broken Access Control, A02 Cryptographic Failures, A03 Injection, and A10 SSRF.
- Verify every finding with a minimal reproduction proof-of-concept or unit test before recommending a fix.

## 4. Required Inputs / Dữ liệu đầu vào

| Input Field | Requirement & Format |
| :--- | :--- |
| **Repository Access & Stack** | Language, framework, package manifests, and entry-point routing files. |
| **Audit Scope** | Target modules, API endpoints, or recent commit range to inspect. |
| **Auth & Role Matrix** | Expected permissions per user role and tenant isolation model. |
| **SAST / Scanner Output** | Optional Semgrep, CodeQL, or Bandit findings to triage alongside manual review. |

**Sample JSON Payload (`input.json`):**
```json
{
  "Repository Access & Stack": "<Language, framework, package manifests, and entr>",
  "Audit Scope": "<Target modules, API endpoints, or recent commit >",
  "Auth & Role Matrix": "<Expected permissions per user role and tenant is>",
  "SAST / Scanner Output": "<Optional Semgrep, CodeQL, or Bandit findings to >"
}
```

## 5. Step-by-Step Workflow / Quy trình thực hiện từng bước

### Step 1: Map Attack Surface and Untrusted Sources
  - Locate all route definitions, GraphQL resolvers, WebSocket handlers, and background job consumers.
  - Identify every untrusted input source: query params, JSON bodies, headers, cookies, uploaded files, and webhook payloads.

### Step 2: Audit Access Control and Session Handling (A01, A07)
  - Verify every protected route enforces both authentication and object-level/function-level authorization.
  - Check session cookie flags (HttpOnly, Secure, SameSite), token expiration, and password hashing algorithms (Argon2id or bcrypt).

### Step 3: Trace Injection and Deserialization Sinks (A03, A08)
  - Search for raw SQL concatenation, shell execution (exec/spawn), template injection, and unsafe XML/YAML/pickle deserialization.
  - Confirm parameterized queries, strict allowlists, and context-aware output encoding are used consistently.

### Step 4: Inspect Crypto, Config, and SSRF Controls (A02, A05, A10)
  - Check for hardcoded secrets, weak algorithms (MD5, SHA1, ECB mode), and disabled TLS certificate verification.
  - Audit outbound HTTP clients for SSRF protections, verbose stack traces in error responses, and overly permissive CORS.

### Step 5: Document Findings and Remediation Patches
  - Record each verified vulnerability with exact file path, line range, OWASP category, severity, and reproduction steps.
  - Provide minimal, idiomatic code patches and regression tests that fail on the vulnerable behavior.

## 6. Rules, Formulas & Guardrails / Quy tắc & Định mức kiểm soát

- Source-to-Sink Rule: Untrusted input must pass through strict type/schema validation and contextual sanitization before reaching any SQL, OS, HTML, or URL sink.
- Fail-Closed Default: Authorization middleware and input validators must deny access when configuration, claims, or policies are missing or malformed.
- Severity Classification: Use CVSS v3.1 base metrics (Attack Vector, Privileges Required, Impact) to rank remediation order.

## 7. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu

### Common Pitfalls to Avoid
- [!] Relying solely on regex-based SAST rules without tracing cross-file middleware and data-flow context.
- [!] Checking authentication at the router level while missing tenant/ownership checks inside service methods.
- [!] Using blocklists for XSS or SQLi filtering instead of parameterized APIs and context-aware encoding.

### Verification Checklist
- [ ] Prioritized Vulnerability Report mapped to OWASP Top 10 (2021) categories with file/line references.
- [ ] Remediation code diffs for all Critical and High findings.
- [ ] Regression test cases covering each fixed vulnerability class.
- [ ] Clean re-scan output from SAST tooling confirming zero remaining Critical/High issues.

## 8. Installation & Repository Layout / Hướng dẫn Cài đặt & Cấu trúc Kho

### Quick Install / Cài đặt nhanh
```bash
git clone https://github.com/vbc-official/sec-owasp-top10-code-audit.git
```

- **Antigravity Plugin:** Copy this repository into `%USERPROFILE%\.gemini\config\plugins\sec-owasp-top10-code-audit` (Windows) or `~/.gemini/config/plugins/sec-owasp-top10-code-audit` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** Copy `skills/sec-owasp-top10-code-audit/` into `.agents/skills/sec-owasp-top10-code-audit` or `.claude/skills/sec-owasp-top10-code-audit`.

### Repository Layout / Cấu trúc tệp
```text
sec-owasp-top10-code-audit/
├── SKILL.md                              # Bilingual EN/VI agent instruction specification
├── skills/sec-owasp-top10-code-audit/SKILL.md         # Plugin-compatible skill path
├── plugin.json                           # Antigravity plugin manifest
├── README.md                             # Bilingual EN/VI user & SEO guide
└── assets/icon.svg
```

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
