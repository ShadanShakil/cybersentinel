"""
CyberSentinel AI — OWASP Top 10 Reference, Remediation Playbook & Report Exporters
==================================================================================
Provides:
  1. Complete OWASP Top 10 (2021) metadata and honest Passive Scope notes.
  2. Copy-paste Remediation Playbook snippets for Nginx, Apache, Flask, Express,
     and .env / DevSecOps security hygiene.
  3. Export builders for downloadable HTML Executive Reports, Markdown Reports,
     and CSV Findings Tables.
"""

from __future__ import annotations

import csv
import html
import io
from typing import Any, Dict, List

OWASP_TOP_10: List[Dict[str, Any]] = [
    {
        "id": "A01",
        "name": "Broken Access Control",
        "short_name": "A01 Access",
        "passive_url": True,
        "passive_file": True,
        "scope_note": "Checked passively via CORS policy headers and wildcard CORS configs.",
    },
    {
        "id": "A02",
        "name": "Cryptographic Failures",
        "short_name": "A02 Crypto",
        "passive_url": True,
        "passive_file": True,
        "scope_note": "Checked via HTTPS transport, HSTS header, and hardcoded secret/key scans.",
    },
    {
        "id": "A03",
        "name": "Injection",
        "short_name": "A03 Injection",
        "passive_url": True,
        "passive_file": True,
        "scope_note": "Checked via CSP XSS defenses and static unsafe eval/SQL/DOM patterns.",
    },
    {
        "id": "A04",
        "name": "Insecure Design",
        "short_name": "A04 Design",
        "passive_url": True,
        "passive_file": True,
        "scope_note": "Checked via clickjacking headers (X-Frame-Options), Referrer-Policy, and PII hygiene.",
    },
    {
        "id": "A05",
        "name": "Security Misconfiguration",
        "short_name": "A05 Misconfig",
        "passive_url": True,
        "passive_file": True,
        "scope_note": "Checked via X-Content-Type-Options, server banners, cookie flags, HTTP verbs & DEBUG flags.",
    },
    {
        "id": "A06",
        "name": "Vulnerable & Outdated Components",
        "short_name": "A06 Outdated",
        "passive_url": True,
        "passive_file": False,
        "scope_note": "Passive banner version fingerprinting only; full SCA requires SBOM/lockfile audit.",
    },
    {
        "id": "A07",
        "name": "Identification & Authentication Failures",
        "short_name": "A07 Auth",
        "passive_url": True,
        "passive_file": True,
        "scope_note": "Checked via session cookie HttpOnly/Secure flags, leaked JWTs, and hardcoded passwords.",
    },
    {
        "id": "A08",
        "name": "Software & Data Integrity Failures",
        "short_name": "A08 Integrity",
        "passive_url": False,
        "passive_file": False,
        "scope_note": "Not Applicable (Passive Scope) — requires CI/CD pipeline & artifact signature audit.",
    },
    {
        "id": "A09",
        "name": "Security Logging & Monitoring Failures",
        "short_name": "A09 Logging",
        "passive_url": False,
        "passive_file": True,
        "scope_note": "Evaluated on log/file uploads for leaked tokens & PII; N/A for URL-only passive scans.",
    },
    {
        "id": "A10",
        "name": "Server-Side Request Forgery (SSRF)",
        "short_name": "A10 SSRF",
        "passive_url": False,
        "passive_file": False,
        "scope_note": "Not Applicable (Passive Scope) — requires active DAST & server network-flow inspection.",
    },
]

REMEDIATION_PLAYBOOK: Dict[str, Dict[str, Any]] = {
    "https": {
        "title": "Enforce HTTPS & Redirect All Plaintext HTTP Traffic",
        "owasp": "A02: Cryptographic Failures",
        "priority": "Critical",
        "summary": "Terminate TLS 1.2/1.3 at your reverse proxy or load balancer and permanently redirect port 80 to 443.",
        "snippets": {
            "Nginx": (
                "server {\n"
                "    listen 80;\n"
                "    server_name example.com www.example.com;\n"
                "    return 301 https://$host$request_uri;\n"
                "}"
            ),
            "Apache": (
                "RewriteEngine On\n"
                "RewriteCond %{HTTPS} !=on\n"
                "RewriteRule ^/?(.*) https://%{SERVER_NAME}/$1 [R=301,L]"
            ),
            "Express.js": (
                "app.use((req, res, next) => {\n"
                "  if (req.headers['x-forwarded-proto'] !== 'https' && process.env.NODE_ENV === 'production') {\n"
                "    return res.redirect(301, `https://${req.headers.host}${req.url}`);\n"
                "  }\n"
                "  next();\n"
                "});"
            ),
        },
    },
    "hsts": {
        "title": "Enable HTTP Strict Transport Security (HSTS)",
        "owasp": "A02: Cryptographic Failures",
        "priority": "High",
        "summary": "Instruct browsers to only connect via HTTPS for at least 1 year (31536000s).",
        "snippets": {
            "Nginx": 'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
            "Apache": 'Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"',
            "Flask": (
                "@app.after_request\n"
                "def add_hsts(response):\n"
                "    response.headers['Strict-Transport-Security'] = 'max-age=63072000; includeSubDomains; preload'\n"
                "    return response"
            ),
            "Express.js": (
                "const helmet = require('helmet');\n"
                "app.use(helmet.hsts({ maxAge: 63072000, includeSubDomains: true, preload: true }));"
            ),
        },
    },
    "csp": {
        "title": "Deploy a Strict Content-Security-Policy (CSP)",
        "owasp": "A03: Injection",
        "priority": "High",
        "summary": "Restrict script, style, and frame sources to trusted origins and eliminate unsafe-inline / unsafe-eval.",
        "snippets": {
            "Nginx": (
                'add_header Content-Security-Policy "default-src \'self\'; script-src \'self\'; '
                'object-src \'none\'; frame-ancestors \'none\'; base-uri \'self\';" always;'
            ),
            "Flask": (
                "@app.after_request\n"
                "def add_csp(response):\n"
                "    response.headers['Content-Security-Policy'] = (\n"
                "        \"default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'\"\n"
                "    )\n"
                "    return response"
            ),
            "Express.js": (
                "app.use(helmet.contentSecurityPolicy({\n"
                "  directives: {\n"
                "    defaultSrc: [\"'self'\"],\n"
                "    scriptSrc: [\"'self'\"],\n"
                "    objectSrc: [\"'none'\"],\n"
                "    frameAncestors: [\"'none'\"]\n"
                "  }\n"
                "}));"
            ),
        },
    },
    "x_frame_options": {
        "title": "Prevent Clickjacking with X-Frame-Options",
        "owasp": "A04: Insecure Design",
        "priority": "Medium",
        "summary": "Disallow external sites from embedding your web application inside an iframe.",
        "snippets": {
            "Nginx": 'add_header X-Frame-Options "DENY" always;',
            "Apache": 'Header always set X-Frame-Options "DENY"',
            "Flask": "response.headers['X-Frame-Options'] = 'DENY'",
            "Express.js": "app.use(helmet.frameguard({ action: 'deny' }));",
        },
    },
    "x_content_type_options": {
        "title": "Disable MIME-Type Sniffing (X-Content-Type-Options)",
        "owasp": "A05: Security Misconfiguration",
        "priority": "Medium",
        "summary": "Force browsers to strictly honor the Content-Type header declared by the server.",
        "snippets": {
            "Nginx": 'add_header X-Content-Type-Options "nosniff" always;',
            "Apache": 'Header always set X-Content-Type-Options "nosniff"',
            "Flask": "response.headers['X-Content-Type-Options'] = 'nosniff'",
            "Express.js": "app.use(helmet.noSniff());",
        },
    },
    "referrer_policy": {
        "title": "Restrict Cross-Origin URL Leakage via Referrer-Policy",
        "owasp": "A04: Insecure Design",
        "priority": "Low",
        "summary": "Send only the origin when navigating cross-origin over HTTPS.",
        "snippets": {
            "Nginx": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
            "Express.js": "app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }));",
        },
    },
    "permissions_policy": {
        "title": "Lock Down Browser APIs with Permissions-Policy",
        "owasp": "A05: Security Misconfiguration",
        "priority": "Low",
        "summary": "Explicitly disable unused browser sensors (camera, microphone, geolocation).",
        "snippets": {
            "Nginx": 'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;',
            "Apache": 'Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"',
        },
    },
    "cors": {
        "title": "Replace Wildcard CORS (*) with Explicit Origin Allowlist",
        "owasp": "A01: Broken Access Control",
        "priority": "High",
        "summary": "Never combine Access-Control-Allow-Origin: * with credentials; allowlist only trusted frontend origins.",
        "snippets": {
            "Flask": (
                "from flask_cors import CORS\n"
                "CORS(app, origins=['https://app.yourdomain.com'], supports_credentials=True)"
            ),
            "Express.js": (
                "const cors = require('cors');\n"
                "app.use(cors({\n"
                "  origin: ['https://app.yourdomain.com'],\n"
                "  credentials: true\n"
                "}));"
            ),
            "Nginx": (
                'add_header Access-Control-Allow-Origin "https://app.yourdomain.com" always;\n'
                'add_header Vary "Origin" always;'
            ),
        },
    },
    "server_banner": {
        "title": "Suppress Server & Framework Version Disclosure Headers",
        "owasp": "A05: Security Misconfiguration",
        "priority": "Medium",
        "summary": "Remove Server and X-Powered-By version strings so attackers cannot trivially fingerprint CVEs.",
        "snippets": {
            "Nginx": "server_tokens off;\nproxy_hide_header X-Powered-By;",
            "Apache": "ServerTokens Prod\nServerSignature Off\nHeader always unset X-Powered-By",
            "Express.js": "app.disable('x-powered-by');",
        },
    },
    "http_methods": {
        "title": "Disable Unnecessary HTTP Methods (TRACE / PUT / DELETE)",
        "owasp": "A05: Security Misconfiguration",
        "priority": "Medium",
        "summary": "Explicitly restrict endpoints to required verbs such as GET, POST, and HEAD.",
        "snippets": {
            "Nginx": (
                "if ($request_method !~ ^(GET|HEAD|POST)$ ) {\n"
                "    return 405;\n"
                "}"
            ),
            "Apache": "TraceEnable Off",
        },
    },
    "cookies": {
        "title": "Harden Session Cookies with Secure, HttpOnly & SameSite",
        "owasp": "A07: Identification & Authentication Failures",
        "priority": "High",
        "summary": "Ensure all authentication cookies prevent JS access, require HTTPS, and resist CSRF.",
        "snippets": {
            "Flask": (
                "app.config.update(\n"
                "    SESSION_COOKIE_SECURE=True,\n"
                "    SESSION_COOKIE_HTTPONLY=True,\n"
                "    SESSION_COOKIE_SAMESITE='Lax',\n"
                ")"
            ),
            "Express.js": (
                "app.use(session({\n"
                "  secret: process.env.SESSION_SECRET,\n"
                "  cookie: { secure: true, httpOnly: true, sameSite: 'strict' }\n"
                "}));"
            ),
        },
    },
    "secrets_env": {
        "title": "Rotate Exposed Secrets & Adopt Secret Management Best Practices",
        "owasp": "A02: Cryptographic Failures",
        "priority": "Critical",
        "summary": "Immediately revoke exposed keys, remove .env from Git history, and load secrets from a managed vault.",
        "snippets": {
            ".env & Git Hygiene": (
                "# 1. Add to .gitignore immediately\n"
                ".env\n"
                ".env.*\n"
                "!.env.example\n\n"
                "# 2. Commit ONLY a sanitized .env.example template\n"
                "AWS_ACCESS_KEY_ID=\n"
                "OPENAI_API_KEY=\n"
                "DATABASE_URL=postgresql://user:password@localhost:5432/appdb"
            ),
            "Python (Vault / Env)": (
                "import os\n\n"
                "API_KEY = os.environ.get('OPENAI_API_KEY')\n"
                "if not API_KEY:\n"
                "    raise RuntimeError('Missing OPENAI_API_KEY in runtime environment')"
            ),
        },
    },
    "pii_masking": {
        "title": "Mask & Tokenize PII Before Storage or Logging",
        "owasp": "A04: Insecure Design",
        "priority": "High",
        "summary": "Apply deterministic redaction or field-level encryption to emails, CNICs, SSNs, and phone numbers.",
        "snippets": {
            "Python Redaction Filter": (
                "import re\n\n"
                "def redact_pii(text: str) -> str:\n"
                "    text = re.sub(r'\\b\\d{5}-\\d{7}-\\d\\b', '[REDACTED-CNIC]', text)\n"
                "    text = re.sub(r'\\b\\d{3}-\\d{2}-\\d{4}\\b', '[REDACTED-SSN]', text)\n"
                "    text = re.sub(r'\\b[\\w.%+-]+@[\\w.-]+\\.[A-Za-z]{2,}\\b', '[REDACTED-EMAIL]', text)\n"
                "    return text"
            ),
        },
    },
    "logging_hygiene": {
        "title": "Sanitize Application Logs to Prevent Token & PII Leakage",
        "owasp": "A09: Security Logging & Monitoring Failures",
        "priority": "High",
        "summary": "Attach a structured logging filter that strips Authorization headers, JWTs, and national IDs before writing to disk.",
        "snippets": {
            "Python Logging Filter": (
                "import logging, re\n\n"
                "class SensitiveDataFilter(logging.Filter):\n"
                "    JWT_RE = re.compile(r'eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+')\n\n"
                "    def filter(self, record: logging.LogRecord) -> bool:\n"
                "        msg = str(record.getMessage())\n"
                "        record.msg = self.JWT_RE.sub('[REDACTED-JWT]', msg)\n"
                "        record.args = ()\n"
                "        return True"
            ),
        },
    },
    "code_injection": {
        "title": "Eliminate Injection Sinks (Parameterized SQL & Safe Parsing)",
        "owasp": "A03: Injection",
        "priority": "High",
        "summary": "Replace eval/exec/shell=True and SQL string concatenation with parameterized queries and safe standard parsers.",
        "snippets": {
            "Python Safe SQL": (
                "# VULNERABLE: cursor.execute(f\"SELECT * FROM users WHERE id = '{uid}'\")\n"
                "# SAFE Parameterized Query:\n"
                "cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))"
            ),
            "Python Safe Subprocess": (
                "import subprocess, ast\n"
                "# Avoid eval() -> use ast.literal_eval() for literals\n"
                "# Avoid shell=True -> pass argument list directly\n"
                "subprocess.run(['ls', '-la'], shell=False, check=True)"
            ),
        },
    },
    "debug_config": {
        "title": "Disable Production Debug Mode & Enforce TLS Verification",
        "owasp": "A05: Security Misconfiguration",
        "priority": "Medium",
        "summary": "Set DEBUG=false and enforce strict SSL certificate verification in all production environments.",
        "snippets": {
            ".env Production": (
                "APP_ENV=production\n"
                "DEBUG=false\n"
                "VERIFY_SSL=true"
            ),
        },
    },
}


def get_relevant_playbooks(
    findings: List[Dict[str, Any]], include_snippets: bool = True
) -> List[Dict[str, Any]]:
    """Return deduplicated remediation playbooks ordered by highest priority first."""
    priority_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    seen = set()
    playbooks: List[Dict[str, Any]] = []

    for finding in findings:
        key = finding.get("remediation_key")
        if key and key in REMEDIATION_PLAYBOOK and key not in seen:
            seen.add(key)
            entry = dict(REMEDIATION_PLAYBOOK[key])
            entry["key"] = key
            if not include_snippets:
                entry["snippets"] = {}
            playbooks.append(entry)

    playbooks.sort(key=lambda item: priority_rank.get(item.get("priority", "Low"), 9))
    return playbooks


def build_markdown_report(report: Dict[str, Any]) -> str:
    """Render a clean, shareable Markdown executive security audit report."""
    pred = report["prediction"]
    findings = report["visible_findings"]
    lines = [
        "# CyberSentinel AI — Security & Privacy Audit Report",
        "",
        f"- **Target:** `{report['target_display']}`",
        f"- **Audit Mode:** {report['scan_type'].upper()}",
        f"- **Timestamp:** {report['timestamp']}",
        f"- **Auditor Tier:** {report['tier']}",
        f"- **Execution Time:** {report['elapsed_ms']:.1f} ms",
        "",
        "## Executive Risk Summary",
        f"- **Security Health Score:** **{pred['health_score']} / 100**",
        f"- **Predicted Risk Tier:** **{pred['risk_tier']}** (Model Confidence: `{pred['confidence'] * 100:.1f}%`)",
        f"- **Total Findings:** {len(findings)}",
        "",
        "## ML Feature Vector",
    ]
    for k, v in pred["feature_vector"].items():
        lines.append(f"- `{k}`: **{v}**")

    lines.append("")
    lines.append("## Findings Breakdown (OWASP Top 10 Mapped)")
    if not findings:
        lines.append("_No security vulnerabilities or privacy exposures detected in passive scope._")
    else:
        lines.append("| Severity | OWASP Category | Finding | Evidence |")
        lines.append("|---|---|---|---|")
        for f in findings:
            ev = str(f.get("evidence", "")).replace("|", "\\|")
            lines.append(
                f"| **{f['severity']}** | {f['owasp_name']} | {f['title']} | `{ev}` |"
            )

    lines.append("")
    lines.append("## AI Agent ReAct Reasoning Trace")
    for idx, step in enumerate(report["reasoning_trace"], start=1):
        lines.append(
            f"{idx}. **[{step['stage']}]** ({step['timestamp_ms']:.0f} ms) — "
            f"{step['thought']} → _{step['observation']}_"
        )

    return "\n".join(lines)


def build_csv_findings(report: Dict[str, Any]) -> str:
    """Export findings to a clean RFC-4180 CSV file."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["Finding ID", "Severity", "OWASP ID", "OWASP Category", "Title", "Evidence", "Description"]
    )
    for f in report["visible_findings"]:
        writer.writerow(
            [
                f.get("id", ""),
                f.get("severity", ""),
                f.get("owasp_id", ""),
                f.get("owasp_name", ""),
                f.get("title", ""),
                f.get("evidence", ""),
                f.get("description", ""),
            ]
        )
    return buf.getvalue()


def build_html_report(report: Dict[str, Any]) -> str:
    """Generate a self-contained, boardroom-ready HTML executive audit report."""
    pred = report["prediction"]
    tier_color = {
        "Low": "#10B981",
        "Medium": "#F59E0B",
        "High": "#EF4444",
    }.get(pred["risk_tier"], "#6366F1")

    rows_html = ""
    for f in report["visible_findings"]:
        sev = html.escape(str(f.get("severity", "")))
        sev_col = {
            "Critical": "#EF4444",
            "High": "#F97316",
            "Medium": "#F59E0B",
            "Low": "#38BDF8",
        }.get(sev, "#94A3B8")
        rows_html += (
            f"<tr>"
            f"<td><span style='background:{sev_col};color:#fff;padding:3px 9px;border-radius:12px;font-size:12px;font-weight:700;'>{sev}</span></td>"
            f"<td>{html.escape(str(f.get('owasp_name', '')))}</td>"
            f"<td><strong>{html.escape(str(f.get('title', '')))}</strong><br/><span style='color:#94A3B8;font-size:12px;'>{html.escape(str(f.get('description', '')))}</span></td>"
            f"<td><code style='background:#0F172A;padding:3px 6px;border-radius:4px;font-size:12px;'>{html.escape(str(f.get('evidence', '')))}</code></td>"
            f"</tr>"
        )

    if not rows_html:
        rows_html = "<tr><td colspan='4' style='text-align:center;color:#10B981;'>No passive security vulnerabilities detected.</td></tr>"

    trace_html = "".join(
        f"<li><strong>[{html.escape(s['stage'])}]</strong> ({s['timestamp_ms']:.0f} ms) — "
        f"{html.escape(s['thought'])} &rarr; <em>{html.escape(s['observation'])}</em></li>"
        for s in report["reasoning_trace"]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>CyberSentinel AI Audit Report — {html.escape(report['target_display'])}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#0B1120; color:#E2E8F0; margin:0; padding:36px; }}
    .container {{ max-width: 1020px; margin: 0 auto; background:#111827; border:1px solid #1E293B; border-radius:14px; padding:32px; }}
    .header {{ display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #1E293B; padding-bottom:20px; }}
    .brand {{ font-size:24px; font-weight:800; color:#38BDF8; letter-spacing:0.3px; }}
    .meta {{ color:#94A3B8; font-size:13px; margin-top:4px; }}
    .kpi-grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:16px; margin:24px 0; }}
    .kpi {{ background:#0F172A; border:1px solid #1E293B; border-radius:10px; padding:16px; }}
    .kpi-label {{ color:#94A3B8; font-size:12px; text-transform:uppercase; letter-spacing:0.6px; }}
    .kpi-val {{ font-size:26px; font-weight:800; margin-top:6px; }}
    table {{ width:100%; border-collapse:collapse; margin-top:14px; font-size:13px; }}
    th, td {{ text-align:left; padding:12px; border-bottom:1px solid #1E293B; vertical-align:top; }}
    th {{ color:#94A3B8; font-size:11px; text-transform:uppercase; letter-spacing:0.6px; background:#0F172A; }}
    h2 {{ color:#F8FAFC; font-size:17px; margin-top:28px; border-left:3px solid #6366F1; padding-left:10px; }}
    ul {{ line-height:1.7; color:#CBD5E1; font-size:13px; }}
    .footer {{ margin-top:32px; padding-top:16px; border-top:1px solid #1E293B; font-size:12px; color:#64748B; text-align:center; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <div class="brand">CyberSentinel AI — Executive Audit Report</div>
        <div class="meta">Target: {html.escape(report['target_display'])} &bull; Generated: {html.escape(report['timestamp'])} &bull; Passive OWASP Top 10 Scope</div>
      </div>
      <div style="background:{tier_color};color:#fff;padding:8px 16px;border-radius:20px;font-weight:800;font-size:14px;">
        {html.escape(pred['risk_tier'].upper())} RISK
      </div>
    </div>
    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Health Score</div><div class="kpi-val" style="color:{tier_color};">{pred['health_score']}/100</div></div>
      <div class="kpi"><div class="kpi-label">ML Confidence</div><div class="kpi-val" style="color:#38BDF8;">{pred['confidence']*100:.1f}%</div></div>
      <div class="kpi"><div class="kpi-label">Findings Detected</div><div class="kpi-val" style="color:#F8FAFC;">{len(report['visible_findings'])}</div></div>
      <div class="kpi"><div class="kpi-label">Audit Latency</div><div class="kpi-val" style="color:#A78BFA;">{report['elapsed_ms']:.0f} ms</div></div>
    </div>
    <h2>Findings &amp; OWASP Top 10 Mapping</h2>
    <table>
      <thead><tr><th>Severity</th><th>OWASP Category</th><th>Finding &amp; Impact</th><th>Redacted Evidence</th></tr></thead>
      <tbody>{rows_html}</tbody>
    </table>
    <h2>Autonomous ReAct Agent Reasoning Trace</h2>
    <ul>{trace_html}</ul>
    <div class="footer">Generated by CyberSentinel AI &bull; Passive, Non-Destructive Digital Security &amp; Privacy Auditor</div>
  </div>
</body>
</html>"""
