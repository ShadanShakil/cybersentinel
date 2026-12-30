"""
CyberSentinel AI — Passive Secret, PII & Static Pattern Scanner
===============================================================
Scans uploaded configuration files, source code, and logs (.env, .py, .js,
.txt, .log, .json, .yaml) using curated regex rules mapped to OWASP Top 10.

Privacy-by-Design:
All detected secrets and PII values are immediately MASKED / REDACTED before
being returned to the API response so sensitive evidence is never exposed raw.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Pattern

SCAN_RULES: List[Dict[str, Any]] = [
    # ---- SECRETS & CREDENTIALS (OWASP A02 / A07) ----
    {
        "id": "SEC-AWS-KEY",
        "name": "AWS Access Key ID",
        "category": "secret",
        "severity": "Critical",
        "owasp_id": "A02",
        "owasp_name": "A02: Cryptographic Failures",
        "tier": "basic",
        "pattern": re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        "remediation_key": "secrets_env",
        "description": "Hardcoded AWS IAM Access Key detected. Rotate immediately in AWS IAM.",
    },
    {
        "id": "SEC-OPENAI-KEY",
        "name": "OpenAI / AI Provider API Key",
        "category": "secret",
        "severity": "Critical",
        "owasp_id": "A02",
        "owasp_name": "A02: Cryptographic Failures",
        "tier": "basic",
        "pattern": re.compile(r"\b(sk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{20,})\b"),
        "remediation_key": "secrets_env",
        "description": "Exposed LLM / payment secret key that could incur unauthorized usage or breach.",
    },
    {
        "id": "SEC-GITHUB-TOKEN",
        "name": "GitHub Personal Access Token",
        "category": "secret",
        "severity": "Critical",
        "owasp_id": "A02",
        "owasp_name": "A02: Cryptographic Failures",
        "tier": "basic",
        "pattern": re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})\b"),
        "remediation_key": "secrets_env",
        "description": "GitHub token exposed in plaintext; revoke via GitHub Developer Settings.",
    },
    {
        "id": "SEC-PRIVATE-KEY",
        "name": "Private Cryptographic Key Block",
        "category": "secret",
        "severity": "Critical",
        "owasp_id": "A02",
        "owasp_name": "A02: Cryptographic Failures",
        "tier": "basic",
        "pattern": re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"),
        "remediation_key": "secrets_env",
        "description": "Embedded private key file compromises TLS/SSH identity and signatures.",
    },
    {
        "id": "SEC-DB-URI",
        "name": "Database Connection String with Embedded Credentials",
        "category": "secret",
        "severity": "Critical",
        "owasp_id": "A02",
        "owasp_name": "A02: Cryptographic Failures",
        "tier": "basic",
        "pattern": re.compile(
            r"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:[^@\s/]+@[^\s'\"]+)",
            re.IGNORECASE,
        ),
        "remediation_key": "secrets_env",
        "description": "Database URI contains plaintext username and password credentials.",
    },
    {
        "id": "SEC-BEARER-JWT",
        "name": "Exposed Bearer JWT / Auth Token",
        "category": "secret",
        "severity": "High",
        "owasp_id": "A07",
        "owasp_name": "A07: Identification and Authentication Failures",
        "tier": "basic",
        "pattern": re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"),
        "remediation_key": "logging_hygiene",
        "description": "JSON Web Token exposed in plaintext can be replayed to hijack user sessions.",
    },
    {
        "id": "SEC-GENERIC-API-KEY",
        "name": "Hardcoded API Key / Secret Token Assignment",
        "category": "secret",
        "severity": "High",
        "owasp_id": "A02",
        "owasp_name": "A02: Cryptographic Failures",
        "tier": "basic",
        "pattern": re.compile(
            r"(?i)\b(?:api[_\-]?key|secret[_\-]?key|access[_\-]?token|auth[_\-]?token|jwt[_\-]?secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{12,})['\"]?"
        ),
        "remediation_key": "secrets_env",
        "description": "Sensitive key or token hardcoded directly in configuration or source code.",
    },
    {
        "id": "SEC-HARDCODED-PASS",
        "name": "Hardcoded Password Credential",
        "category": "secret",
        "severity": "High",
        "owasp_id": "A07",
        "owasp_name": "A07: Identification and Authentication Failures",
        "tier": "basic",
        "pattern": re.compile(
            r"(?i)\b(?:password|passwd|db_pass|admin_pass|pwd)\s*[:=]\s*['\"]?([^\s'\"#,;]{6,})['\"]?"
        ),
        "remediation_key": "secrets_env",
        "description": "Plaintext password found; store secrets in a vault or runtime environment.",
    },
    # ---- PII EXPOSURE (OWASP A04 / A09) ----
    {
        "id": "PII-EMAIL",
        "name": "Exposed Personal Email Address (PII)",
        "category": "pii",
        "severity": "Medium",
        "owasp_id": "A04",
        "owasp_name": "A04: Insecure Design",
        "tier": "basic",
        "pattern": re.compile(r"\b([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b"),
        "remediation_key": "pii_masking",
        "description": "Unmasked email address found in file/logs; apply PII redaction before storage.",
    },
    {
        "id": "PII-CNIC",
        "name": "Exposed National ID / CNIC Number (PII)",
        "category": "pii",
        "severity": "Critical",
        "owasp_id": "A04",
        "owasp_name": "A04: Insecure Design",
        "tier": "basic",
        "pattern": re.compile(r"\b(\d{5}-\d{7}-\d)\b"),
        "remediation_key": "pii_masking",
        "description": "Government-issued National ID (CNIC format) exposed in plaintext.",
    },
    {
        "id": "PII-SSN",
        "name": "Exposed Social Security Number / Tax ID (PII)",
        "category": "pii",
        "severity": "Critical",
        "owasp_id": "A04",
        "owasp_name": "A04: Insecure Design",
        "tier": "basic",
        "pattern": re.compile(r"\b(\d{3}-\d{2}-\d{4})\b"),
        "remediation_key": "pii_masking",
        "description": "Sensitive national identification number (SSN format) exposed in plaintext.",
    },
    {
        "id": "PII-PHONE",
        "name": "Exposed Phone Number (PII)",
        "category": "pii",
        "severity": "Low",
        "owasp_id": "A04",
        "owasp_name": "A04: Insecure Design",
        "tier": "premium",
        "pattern": re.compile(r"(?<!\d)(\+\d{1,3}[\s\-]?\d{3}[\s\-]?\d{7})(?!\d)"),
        "remediation_key": "pii_masking",
        "description": "Personal phone number stored without masking or tokenization.",
    },
    # ---- PREMIUM STATIC OWASP INDICATORS (A01, A03, A05) ----
    {
        "id": "CODE-INJECTION-EVAL",
        "name": "Unsafe Dynamic Execution (eval / exec / shell=True)",
        "category": "owasp_static",
        "severity": "High",
        "owasp_id": "A03",
        "owasp_name": "A03: Injection",
        "tier": "premium",
        "pattern": re.compile(r"\b(eval\s*\(|exec\s*\(|subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True)"),
        "remediation_key": "code_injection",
        "description": "Dynamic code/shell execution can lead to Remote Code Execution (RCE) if tainted.",
    },
    {
        "id": "CODE-SQL-CONCAT",
        "name": "Potential Raw SQL String Interpolation",
        "category": "owasp_static",
        "severity": "High",
        "owasp_id": "A03",
        "owasp_name": "A03: Injection",
        "tier": "premium",
        "pattern": re.compile(
            r"(?i)(f['\"]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*\{|(?:SELECT|DELETE)\b[^;\n]*\+\s*[A-Za-z_]\w*)"
        ),
        "remediation_key": "code_injection",
        "description": "Concatenating variables into SQL statements risks SQL Injection; use parameterized queries.",
    },
    {
        "id": "CODE-XSS-DOM",
        "name": "Unsafe DOM Injection Sink (innerHTML / dangerouslySetInnerHTML)",
        "category": "owasp_static",
        "severity": "Medium",
        "owasp_id": "A03",
        "owasp_name": "A03: Injection",
        "tier": "premium",
        "pattern": re.compile(r"\b(innerHTML\s*=|dangerouslySetInnerHTML)"),
        "remediation_key": "code_injection",
        "description": "Direct HTML injection into DOM without sanitization introduces XSS risks.",
    },
    {
        "id": "CFG-DEBUG-MODE",
        "name": "Debug Mode / Disabled SSL Verification in Config",
        "category": "owasp_static",
        "severity": "Medium",
        "owasp_id": "A05",
        "owasp_name": "A05: Security Misconfiguration",
        "tier": "premium",
        "pattern": re.compile(
            r"(?i)\b(DEBUG\s*[:=]\s*true|VERIFY_SSL\s*[:=]\s*false|rejectUnauthorized\s*:\s*false)"
        ),
        "remediation_key": "debug_config",
        "description": "Running production services with DEBUG enabled or TLS verification disabled leaks stack traces or allows MitM.",
    },
    {
        "id": "CFG-CORS-WILDCARD",
        "name": "Wildcard CORS Configuration in Source/Config",
        "category": "owasp_static",
        "severity": "High",
        "owasp_id": "A01",
        "owasp_name": "A01: Broken Access Control",
        "tier": "premium",
        "pattern": re.compile(
            r"(?i)(CORS_ALLOW_ALL_ORIGINS\s*=\s*True|Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"])"
        ),
        "remediation_key": "cors",
        "description": "Wildcard CORS configuration permits arbitrary origins to interact with APIs.",
    },
]

BENIGN_PLACEHOLDERS = {
    "changeme",
    "your_api_key_here",
    "example",
    "placeholder",
    "none",
    "null",
    "false",
    "true",
    "xxxxxx",
}


def mask_sensitive_value(value: str, category: str) -> str:
    """Redact a matched secret or PII string while keeping minimal audit context."""
    val = value.strip()
    if not val:
        return "****"

    if category == "pii":
        if "@" in val:
            local, domain = val.split("@", 1)
            prefix = local[:2] if len(local) > 2 else local[:1]
            return f"{prefix}***@{domain}"
        if len(val) >= 8:
            return f"{val[:4]}{'*' * (len(val) - 6)}{val[-2:]}"
        return f"{val[:2]}****"

    if category == "secret":
        if len(val) <= 8:
            return f"{val[:2]}{'*' * max(4, len(val) - 2)}"
        return f"{val[:4]}{'*' * min(12, len(val) - 7)}{val[-3:]}"

    return val if len(val) <= 72 else f"{val[:69]}..."


def scan_text_content(
    content: str,
    filename: str = "uploaded_file.txt",
    include_premium_checks: bool = True,
) -> Dict[str, Any]:
    """Passively scan text content line-by-line for secrets, PII, and static OWASP risks."""
    if not content or not content.strip():
        return {
            "success": False,
            "filename": filename,
            "lines_scanned": 0,
            "secrets_found": 0,
            "pii_found": 0,
            "static_owasp_found": 0,
            "findings": [],
            "all_findings": [],
            "basic_findings": [],
            "premium_only_findings": [],
            "passed_checks": [],
            "error": "Uploaded file is empty or contains no readable text.",
        }

    is_log_file = filename.lower().endswith(".log") or "log" in filename.lower()
    lines = content.splitlines()

    all_findings: List[Dict[str, Any]] = []
    seen_line_rule_pairs = set()

    secrets_found = 0
    pii_found = 0
    static_owasp_found = 0

    for line_no, line_text in enumerate(lines, start=1):
        if not line_text.strip():
            continue

        for rule in SCAN_RULES:
            pattern: Pattern[str] = rule["pattern"]
            for match in pattern.finditer(line_text):
                matched_val = match.group(1) if match.lastindex else match.group(0)
                if matched_val.lower().strip("'\"") in BENIGN_PLACEHOLDERS:
                    continue

                dedup_key = (line_no, rule["id"], matched_val)
                if dedup_key in seen_line_rule_pairs:
                    continue
                seen_line_rule_pairs.add(dedup_key)

                owasp_id = rule["owasp_id"]
                owasp_name = rule["owasp_name"]
                remediation_key = rule["remediation_key"]
                if is_log_file and rule["category"] in ("secret", "pii"):
                    owasp_id = "A09"
                    owasp_name = "A09: Security Logging and Monitoring Failures"
                    remediation_key = "logging_hygiene"

                masked = mask_sensitive_value(matched_val, rule["category"])
                redacted_line = line_text.replace(matched_val, masked).strip()
                if len(redacted_line) > 110:
                    redacted_line = redacted_line[:107] + "..."

                if rule["category"] == "secret":
                    secrets_found += 1
                elif rule["category"] == "pii":
                    pii_found += 1
                else:
                    static_owasp_found += 1

                all_findings.append(
                    {
                        "id": f"{rule['id']}-L{line_no}",
                        "rule_id": rule["id"],
                        "title": rule["name"],
                        "category": rule["category"],
                        "severity": rule["severity"],
                        "owasp_id": owasp_id,
                        "owasp_name": owasp_name,
                        "tier": rule["tier"],
                        "line_number": line_no,
                        "masked_match": masked,
                        "evidence": f"Line {line_no}: {redacted_line}",
                        "description": rule["description"],
                        "remediation_key": remediation_key,
                    }
                )

    passed_checks: List[Dict[str, Any]] = []
    if secrets_found == 0:
        passed_checks.append(
            {
                "check": "Hardcoded Secrets Hygiene",
                "owasp_id": "A02",
                "detail": f"No API keys, tokens, or plaintext passwords detected across {len(lines)} lines.",
            }
        )
    if pii_found == 0:
        passed_checks.append(
            {
                "check": "PII Redaction Hygiene",
                "owasp_id": "A04",
                "detail": "No unmasked emails, CNICs, or SSNs detected.",
            }
        )
    if static_owasp_found == 0:
        passed_checks.append(
            {
                "check": "Static Injection & Config Safety",
                "owasp_id": "A03",
                "detail": "No unsafe eval/SQL concatenation or debug misconfigurations detected.",
            }
        )

    basic_findings = [f for f in all_findings if f["tier"] == "basic"]
    premium_only_findings = [f for f in all_findings if f["tier"] == "premium"]

    # For Free tier, redact line-level details on basic file findings to showcase Pro gating
    if not include_premium_checks:
        free_safe_findings = []
        for f in basic_findings:
            copy_f = dict(f)
            copy_f["line_number"] = None
            copy_f["masked_match"] = None
            copy_f["evidence"] = (
                "Locked in Free Demo — Sign in to Pro to inspect exact line number & redacted evidence."
            )
            free_safe_findings.append(copy_f)
        visible_findings = free_safe_findings
    else:
        visible_findings = all_findings

    return {
        "success": True,
        "filename": filename,
        "lines_scanned": len(lines),
        "secrets_found": secrets_found,
        "pii_found": pii_found,
        "static_owasp_found": static_owasp_found,
        "findings": visible_findings,
        "all_findings": all_findings,
        "basic_findings": basic_findings,
        "premium_only_findings": premium_only_findings,
        "passed_checks": passed_checks,
        "error": None,
    }
