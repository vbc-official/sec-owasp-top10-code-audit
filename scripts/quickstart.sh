#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="152"
SKILL_SLUG="sec-owasp-top10-code-audit"
REPO_URL="https://github.com/vbc-official/sec-owasp-top10-code-audit.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Repository Access & Stack" "Language, framework, package manifests, and entry-point routing files."
  printf '  - %s: %s\n' "Audit Scope" "Target modules, API endpoints, or recent commit range to inspect."
  printf '  - %s: %s\n' "Auth & Role Matrix" "Expected permissions per user role and tenant isolation model."
  printf '  - %s: %s\n' "SAST / Scanner Output" "Optional Semgrep, CodeQL, or Bandit findings to triage alongside manual review."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Prioritized Vulnerability Report mapped to OWASP Top 10 (2021) categories with file/line references."
  printf '%s\n' "2. [ ] Remediation code diffs for all Critical and High findings."
  printf '%s\n' "3. [ ] Regression test cases covering each fixed vulnerability class."
  printf '%s\n' "4. [ ] Clean re-scan output from SAST tooling confirming zero remaining Critical/High issues."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
