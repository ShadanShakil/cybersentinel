"""
CyberSentinel AI — 5 Standardized One-Click Demo Scenarios
==========================================================
100% offline-ready presets for instant executive evaluation:
  1. Well-Secured Enterprise Site (Low Risk)
  2. Misconfigured Startup Web App (High Risk)
  3. Leaky .env Configuration File (Critical Secrets)
  4. Application Log with Exposed PII (Emails & National IDs)
  5. Invalid / Unreachable Input (Graceful Error Handling)

All credentials, emails, and national IDs below are 100% synthetic fixtures.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

DEMO_SCENARIOS: List[Dict[str, Any]] = [
    {
        "id": "enterprise_secure",
        "label": "Well-Secured Enterprise Site",
        "short_label": "1. Enterprise Site",
        "badge": "LOW RISK",
        "mode": "url",
        "target_display": "https://portal.aegis-enterprise.io",
        "description": (
            "Hardened FinTech web portal using HTTPS, strict HSTS, CSP, "
            "clickjacking defense, hardened cookies, and zero version banners."
        ),
        "simulated_http": {
            "url": "https://portal.aegis-enterprise.io",
            "status_code": 200,
            "headers": {
                "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
                "Content-Security-Policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'; object-src 'none'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
                "Access-Control-Allow-Origin": "https://portal.aegis-enterprise.io",
                "Cache-Control": "no-store, max-age=0",
            },
            "set_cookies": [
                "__Host-session=v2_98a7c6e5d4; Path=/; Secure; HttpOnly; SameSite=Strict"
            ],
        },
    },
    {
        "id": "startup_misconfigured",
        "label": "Misconfigured Startup Web App",
        "short_label": "2. Startup Web App",
        "badge": "HIGH RISK",
        "mode": "url",
        "target_display": "http://api.fastlaunch-startup.io",
        "description": (
            "Early-stage SaaS endpoint served over plaintext HTTP with missing core "
            "headers, wildcard CORS, Apache/PHP banners, TRACE verb, and weak cookies."
        ),
        "simulated_http": {
            "url": "http://api.fastlaunch-startup.io",
            "status_code": 200,
            "headers": {
                "Server": "Apache/2.4.29 (Ubuntu)",
                "X-Powered-By": "PHP/7.2.15",
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
                "Allow": "GET, POST, PUT, DELETE, TRACE, OPTIONS",
                "Content-Type": "application/json",
            },
            "set_cookies": [
                "PHPSESSID=9a8b7c6d5e4f3a2b1c; Path=/",
                "auth_pref=remember_me; Path=/; HttpOnly",
            ],
        },
    },
    {
        "id": "leaky_env",
        "label": "Leaky .env Configuration File",
        "short_label": "3. Leaky .env File",
        "badge": "CRITICAL SECRETS",
        "mode": "file",
        "target_display": "production.env",
        "description": (
            "Accidentally committed .env file exposing synthetic AWS & OpenAI keys, "
            "database URI password, wildcard CORS, and DEBUG=true."
        ),
        "file_name": "production.env",
        "file_content": """# FastLaunch Production Environment Configuration (SYNTHETIC DEMO DATA)
APP_ENV=production
DEBUG=true
VERIFY_SSL=false
CORS_ALLOW_ALL_ORIGINS=True

# Cloud & Payment Provider Keys
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
OPENAI_API_KEY=sk-live-98a7f6d5c4b3a29182736455aabbccdd
GITHUB_DEPLOY_TOKEN=ghp_7xK9mN2pQ4rS6tU8vW0yZ1aB3cD5eF

# Database & Auth Credentials
DATABASE_URL=postgresql://admin_prod:Sup3rS3cretDBPass!@db.internal.fastlaunch.io:5432/payments
JWT_SECRET=fl_prod_jwt_signing_key_9988776655
ADMIN_PASSWORD=AdminProd#2026!

# Maintainer Contact
OPS_CONTACT_EMAIL=devops.lead@fastlaunch-startup.io
""",
    },
    {
        "id": "pii_app_log",
        "label": "Application Log with Exposed PII",
        "short_label": "4. PII & Log Leak",
        "badge": "PII & LOG LEAK",
        "mode": "file",
        "target_display": "customer_kyc_service.log",
        "description": (
            "Production KYC microservice log inadvertently printing customer emails, "
            "National IDs (CNIC & SSN), phone numbers, and raw Bearer JWT tokens."
        ),
        "file_name": "customer_kyc_service.log",
        "file_content": """2026-12-29 09:14:02 [INFO] kyc-worker - Starting identity verification batch #4081
2026-12-29 09:14:04 [INFO] kyc-worker - Verifying applicant email=ayesha.khan@fintech-demo.pk cnic=42101-7654321-3 phone=+92-300-5551234
2026-12-29 09:14:07 [WARN] kyc-worker - Retry triggered for applicant email=bilal.ahmed@corp-demo.org cnic=35202-9876543-1
2026-12-29 09:14:11 [ERROR] auth-proxy - Upstream timeout using token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfOTAxMiIsInJvbGUiOiJhZG1pbiJ9.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
2026-12-29 09:14:15 [INFO] kyc-worker - Cross-border applicant email=john.miller@northstar-demo.com ssn=123-45-6789 phone=+1-415-5550199
2026-12-29 09:14:19 [DEBUG] db-sync - Fallback query executed: SELECT * FROM kyc_records WHERE id = ' + user_input_id
2026-12-29 09:14:22 [INFO] kyc-worker - Batch #4081 completed with 1 upstream warning
""",
    },
    {
        "id": "invalid_unreachable",
        "label": "Invalid / Unreachable Input",
        "short_label": "5. Error Handling",
        "badge": "ERROR HANDLING",
        "mode": "url",
        "target_display": "https://unreachable-node.invalid-demo.local",
        "description": (
            "Demonstrates resilient agent error handling when a target host cannot be "
            "resolved—zero crashes, crisp diagnostic trace."
        ),
        "simulated_error": (
            "DNS resolution failed for 'unreachable-node.invalid-demo.local' "
            "(simulated unreachable host). Verify domain spelling, network access, "
            "or try an offline file/demo scenario."
        ),
    },
]


def get_demo_scenario(scenario_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve a demo scenario specification by its unique ID."""
    for scenario in DEMO_SCENARIOS:
        if scenario["id"] == scenario_id:
            return scenario
    return None


def list_demo_summaries() -> List[Dict[str, Any]]:
    """Return lightweight scenario metadata for frontend display."""
    return [
        {
            "id": sc["id"],
            "label": sc["label"],
            "short_label": sc["short_label"],
            "badge": sc["badge"],
            "mode": sc["mode"],
            "target_display": sc["target_display"],
            "description": sc["description"],
        }
        for sc in DEMO_SCENARIOS
    ]
