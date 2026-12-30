"""
CyberSentinel AI — Passive HTTP Header, Cookie & CORS Scanner
=============================================================
Performs strictly passive, read-only HTTP inspection (no fuzzing, no active
exploitation, no port scanning). Every finding is mapped to the OWASP Top 10
(2021) framework and tagged with a tier requirement ("basic" vs. "premium")
so the Freemium access layer can cleanly gate advanced checks.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests

DEFAULT_USER_AGENT = (
    "CyberSentinel-AI/2.0 (+Passive Security Auditor; Non-Destructive)"
)

# Core security headers checked in the Free (Basic) tier
BASIC_SECURITY_HEADERS: List[Dict[str, str]] = [
    {
        "header": "Strict-Transport-Security",
        "title": "Missing HSTS (Strict-Transport-Security)",
        "owasp_id": "A02",
        "owasp_name": "A02: Cryptographic Failures",
        "severity": "High",
        "remediation_key": "hsts",
        "description": (
            "HSTS forces browsers to communicate exclusively over HTTPS, "
            "preventing SSL-stripping and protocol downgrade attacks."
        ),
    },
    {
        "header": "Content-Security-Policy",
        "title": "Missing Content-Security-Policy (CSP)",
        "owasp_id": "A03",
        "owasp_name": "A03: Injection",
        "severity": "High",
        "remediation_key": "csp",
        "description": (
            "Without a strict CSP header, the application has reduced defense-in-depth "
            "against Cross-Site Scripting (XSS) and unauthorized script execution."
        ),
    },
    {
        "header": "X-Frame-Options",
        "title": "Missing X-Frame-Options Header",
        "owasp_id": "A04",
        "owasp_name": "A04: Insecure Design",
        "severity": "Medium",
        "remediation_key": "x_frame_options",
        "description": (
            "Absence of X-Frame-Options (or CSP frame-ancestors) allows attackers to "
            "embed this page in a malicious iframe for clickjacking attacks."
        ),
    },
    {
        "header": "X-Content-Type-Options",
        "title": "Missing X-Content-Type-Options Header",
        "owasp_id": "A05",
        "owasp_name": "A05: Security Misconfiguration",
        "severity": "Medium",
        "remediation_key": "x_content_type_options",
        "description": (
            "Missing 'nosniff' directive lets browsers MIME-sniff responses away from "
            "the declared Content-Type, potentially executing uploaded data as scripts."
        ),
    },
]

VERSION_REGEX = re.compile(r"([A-Za-z\-]+)\s*/\s*(\d+(?:\.\d+)+)")


def normalize_url(raw_url: str) -> Tuple[Optional[str], Optional[str]]:
    """Validate and normalize a user-entered URL."""
    if not raw_url or not raw_url.strip():
        return None, "Target URL cannot be empty."

    cleaned = raw_url.strip()
    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        return None, f"Unsupported URL scheme '{parsed.scheme}'. Use http:// or https://."
    if not parsed.netloc or ("." not in parsed.netloc and "localhost" not in parsed.netloc):
        return None, (
            f"Invalid target hostname '{parsed.netloc or cleaned}'. "
            "Provide a valid domain like https://example.com."
        )
    if any(ch in parsed.netloc for ch in (" ", "<", ">", '"', "'")):
        return None, "URL contains illegal characters."

    return cleaned, None


def analyze_headers_dict(
    url: str,
    headers: Dict[str, str],
    status_code: int = 200,
    set_cookie_headers: Optional[List[str]] = None,
    include_premium_checks: bool = True,
) -> Dict[str, Any]:
    """
    Passive HTTP header analyzer shared by both live HTTP responses and offline
    demo scenarios.
    """
    norm_headers: Dict[str, str] = {k.lower(): str(v) for k, v in headers.items()}
    parsed = urlparse(url)
    is_https = parsed.scheme.lower() == "https"

    findings: List[Dict[str, Any]] = []
    passed_checks: List[Dict[str, Any]] = []
    missing_headers_count = 0

    # 1. BASIC CHECK: Transport Encryption (HTTPS) — OWASP A02
    if not is_https:
        findings.append(
            {
                "id": "HDR-HTTPS",
                "title": "Unencrypted HTTP Transport (No HTTPS)",
                "severity": "Critical",
                "owasp_id": "A02",
                "owasp_name": "A02: Cryptographic Failures",
                "tier": "basic",
                "evidence": f"Target served over plaintext scheme: {parsed.scheme}://",
                "description": (
                    "Traffic between users and this endpoint is unencrypted and vulnerable "
                    "to passive eavesdropping and Man-in-the-Middle (MitM) tampering."
                ),
                "remediation_key": "https",
            }
        )
    else:
        passed_checks.append(
            {
                "check": "HTTPS Transport Encryption",
                "owasp_id": "A02",
                "detail": "Endpoint uses encrypted HTTPS protocol.",
            }
        )

    # 2. BASIC CHECKS: Core 4 Security Headers
    for spec in BASIC_SECURITY_HEADERS:
        key = spec["header"].lower()
        value = norm_headers.get(key)

        if key == "x-frame-options" and not value:
            csp_val = norm_headers.get("content-security-policy", "")
            if "frame-ancestors" in csp_val.lower():
                passed_checks.append(
                    {
                        "check": "Clickjacking Protection (CSP frame-ancestors)",
                        "owasp_id": "A04",
                        "detail": "Protected via CSP frame-ancestors directive.",
                    }
                )
                continue

        if not value:
            missing_headers_count += 1
            findings.append(
                {
                    "id": f"HDR-{key.upper().replace('-', '_')}",
                    "title": spec["title"],
                    "severity": spec["severity"],
                    "owasp_id": spec["owasp_id"],
                    "owasp_name": spec["owasp_name"],
                    "tier": "basic",
                    "evidence": f"Header '{spec['header']}' not present in HTTP response.",
                    "description": spec["description"],
                    "remediation_key": spec["remediation_key"],
                }
            )
        else:
            if key == "x-content-type-options" and "nosniff" not in value.lower():
                missing_headers_count += 1
                findings.append(
                    {
                        "id": "HDR-XCTO-WEAK",
                        "title": "Weak X-Content-Type-Options Value",
                        "severity": "Low",
                        "owasp_id": "A05",
                        "owasp_name": "A05: Security Misconfiguration",
                        "tier": "basic",
                        "evidence": f"X-Content-Type-Options: {value} (expected 'nosniff')",
                        "description": "Header is present but not configured to 'nosniff'.",
                        "remediation_key": "x_content_type_options",
                    }
                )
            elif key == "content-security-policy" and (
                "'unsafe-inline'" in value.lower() or "'unsafe-eval'" in value.lower()
            ):
                findings.append(
                    {
                        "id": "HDR-CSP-UNSAFE",
                        "title": "Permissive Content-Security-Policy ('unsafe-inline'/'unsafe-eval')",
                        "severity": "Medium",
                        "owasp_id": "A03",
                        "owasp_name": "A03: Injection",
                        "tier": "premium",
                        "evidence": f"Content-Security-Policy: {value[:120]}",
                        "description": (
                            "CSP permits unsafe-inline or unsafe-eval, weakening XSS mitigation."
                        ),
                        "remediation_key": "csp",
                    }
                )
            else:
                passed_checks.append(
                    {
                        "check": spec["header"],
                        "owasp_id": spec["owasp_id"],
                        "detail": f"Present ({value[:80]})",
                    }
                )

    # 3. PREMIUM PASSIVE CHECKS (OWASP A01, A04, A05, A06, A07)
    if "referrer-policy" not in norm_headers:
        missing_headers_count += 1
        findings.append(
            {
                "id": "HDR-REFERRER-POLICY",
                "title": "Missing Referrer-Policy Header",
                "severity": "Low",
                "owasp_id": "A04",
                "owasp_name": "A04: Insecure Design",
                "tier": "premium",
                "evidence": "Header 'Referrer-Policy' absent; full URLs may leak to third parties.",
                "description": (
                    "Without Referrer-Policy, sensitive query tokens or internal URLs can be "
                    "sent in the Referer header when navigating to external domains."
                ),
                "remediation_key": "referrer_policy",
            }
        )
    else:
        passed_checks.append(
            {
                "check": "Referrer-Policy",
                "owasp_id": "A04",
                "detail": f"Present ({norm_headers['referrer-policy']})",
            }
        )

    if "permissions-policy" not in norm_headers:
        missing_headers_count += 1
        findings.append(
            {
                "id": "HDR-PERMISSIONS-POLICY",
                "title": "Missing Permissions-Policy Header",
                "severity": "Low",
                "owasp_id": "A05",
                "owasp_name": "A05: Security Misconfiguration",
                "tier": "premium",
                "evidence": "Header 'Permissions-Policy' not configured.",
                "description": (
                    "Permissions-Policy restricts browser APIs (camera, microphone, geolocation) "
                    "to reduce blast radius if third-party scripts are compromised."
                ),
                "remediation_key": "permissions_policy",
            }
        )
    else:
        passed_checks.append(
            {
                "check": "Permissions-Policy",
                "owasp_id": "A05",
                "detail": "Browser feature restrictions configured.",
            }
        )

    # CORS Misconfiguration (OWASP A01)
    acao = norm_headers.get("access-control-allow-origin", "")
    acac = norm_headers.get("access-control-allow-credentials", "").lower()
    if acao.strip() == "*":
        severity = "Critical" if acac == "true" else "High"
        findings.append(
            {
                "id": "HDR-CORS-WILDCARD",
                "title": "Overly Permissive CORS Policy (Access-Control-Allow-Origin: *)",
                "severity": severity,
                "owasp_id": "A01",
                "owasp_name": "A01: Broken Access Control",
                "tier": "premium",
                "evidence": (
                    f"Access-Control-Allow-Origin: {acao}"
                    + (f" | Access-Control-Allow-Credentials: {acac}" if acac else "")
                ),
                "description": (
                    "Wildcard CORS permits any external website to read responses from this "
                    "endpoint, risking unauthorized cross-origin data exposure."
                ),
                "remediation_key": "cors",
            }
        )
    else:
        passed_checks.append(
            {
                "check": "CORS Policy Hygiene",
                "owasp_id": "A01",
                "detail": f"No wildcard CORS detected ({acao or 'Restricted / Same-Origin'}).",
            }
        )

    # Passively advertised risky HTTP methods
    allow_methods = (
        norm_headers.get("allow", "")
        + " "
        + norm_headers.get("access-control-allow-methods", "")
    ).upper()
    risky_methods = [m for m in ("TRACE", "TRACK", "DELETE", "PUT") if m in allow_methods]
    if risky_methods:
        findings.append(
            {
                "id": "HDR-HTTP-METHODS",
                "title": f"Potentially Insecure HTTP Methods Advertised ({', '.join(risky_methods)})",
                "severity": "Medium",
                "owasp_id": "A05",
                "owasp_name": "A05: Security Misconfiguration",
                "tier": "premium",
                "evidence": f"Advertised methods header includes: {', '.join(risky_methods)}",
                "description": (
                    "Exposing dangerous HTTP verbs such as TRACE or unrestricted PUT/DELETE "
                    "increases attack surface for Cross-Site Tracing and unauthorized writes."
                ),
                "remediation_key": "http_methods",
            }
        )

    # Server / X-Powered-By Version Disclosure (A05 + A06)
    for tech_header in ("server", "x-powered-by", "x-aspnet-version"):
        if tech_header in norm_headers and norm_headers[tech_header].strip():
            val = norm_headers[tech_header].strip()
            version_match = VERSION_REGEX.search(val)
            findings.append(
                {
                    "id": f"HDR-INFO-{tech_header.upper().replace('-', '_')}",
                    "title": f"Server Technology Disclosure via '{tech_header.title()}' Header",
                    "severity": "Medium" if version_match else "Low",
                    "owasp_id": "A05",
                    "owasp_name": "A05: Security Misconfiguration",
                    "tier": "premium",
                    "evidence": f"{tech_header.title()}: {val}",
                    "description": (
                        "Exposing exact backend framework or web server banners helps attackers "
                        "fingerprint stack versions and target known CVEs."
                    ),
                    "remediation_key": "server_banner",
                }
            )
            if version_match:
                findings.append(
                    {
                        "id": f"HDR-VER-{tech_header.upper().replace('-', '_')}",
                        "title": f"Exposed Component Version Fingerprint ({version_match.group(0)})",
                        "severity": "Medium",
                        "owasp_id": "A06",
                        "owasp_name": "A06: Vulnerable and Outdated Components",
                        "tier": "premium",
                        "evidence": f"Banner discloses exact version: {version_match.group(0)}",
                        "description": (
                            "Publicly advertising specific software versions enables automated "
                            "exploit matching against outdated server components."
                        ),
                        "remediation_key": "server_banner",
                    }
                )

    # Cookie Security Flags (HttpOnly, Secure, SameSite) — OWASP A05 & A07
    cookie_list: List[str] = []
    if set_cookie_headers:
        cookie_list.extend(set_cookie_headers)
    elif "set-cookie" in norm_headers:
        cookie_list.append(norm_headers["set-cookie"])

    for idx, cookie_str in enumerate(cookie_list, start=1):
        c_lower = cookie_str.lower()
        cookie_name = (
            cookie_str.split("=", 1)[0].strip() if "=" in cookie_str else f"Cookie #{idx}"
        )
        missing_flags: List[str] = []
        if "httponly" not in c_lower:
            missing_flags.append("HttpOnly")
        if "secure" not in c_lower:
            missing_flags.append("Secure")
        if "samesite" not in c_lower:
            missing_flags.append("SameSite")

        if missing_flags:
            findings.append(
                {
                    "id": f"HDR-COOKIE-{idx}",
                    "title": f"Insecure Cookie Flags on '{cookie_name}' (Missing {', '.join(missing_flags)})",
                    "severity": (
                        "High"
                        if ("HttpOnly" in missing_flags or "Secure" in missing_flags)
                        else "Medium"
                    ),
                    "owasp_id": "A07" if "HttpOnly" in missing_flags else "A05",
                    "owasp_name": (
                        "A07: Identification and Authentication Failures"
                        if "HttpOnly" in missing_flags
                        else "A05: Security Misconfiguration"
                    ),
                    "tier": "premium",
                    "evidence": f"Set-Cookie '{cookie_name}' missing attributes: {', '.join(missing_flags)}",
                    "description": (
                        "Session and auth cookies without Secure, HttpOnly, and SameSite flags "
                        "are susceptible to XSS session theft, network interception, and CSRF."
                    ),
                    "remediation_key": "cookies",
                }
            )
        else:
            passed_checks.append(
                {
                    "check": f"Cookie '{cookie_name}' Hardening",
                    "owasp_id": "A07",
                    "detail": "Secure, HttpOnly, and SameSite flags all present.",
                }
            )

    basic_findings = [f for f in findings if f["tier"] == "basic"]
    premium_only_findings = [f for f in findings if f["tier"] == "premium"]

    return {
        "success": True,
        "url": url,
        "status_code": status_code,
        "is_https": is_https,
        "raw_headers": headers if include_premium_checks else {},
        "missing_headers": missing_headers_count,
        "findings": findings if include_premium_checks else basic_findings,
        "all_findings": findings,
        "basic_findings": basic_findings,
        "premium_only_findings": premium_only_findings,
        "passed_checks": passed_checks,
        "error": None,
    }


def scan_url_headers(
    raw_url: str,
    timeout: float = 6.0,
    include_premium_checks: bool = True,
) -> Dict[str, Any]:
    """Execute a safe, passive HTTP GET request against a live URL."""
    normalized_url, err = normalize_url(raw_url)
    if err or not normalized_url:
        return {
            "success": False,
            "url": raw_url,
            "status_code": None,
            "is_https": False,
            "raw_headers": {},
            "missing_headers": 0,
            "findings": [],
            "all_findings": [],
            "basic_findings": [],
            "premium_only_findings": [],
            "passed_checks": [],
            "error": err or "Invalid URL.",
        }

    try:
        response = requests.get(
            normalized_url,
            headers={"User-Agent": DEFAULT_USER_AGENT},
            timeout=timeout,
            allow_redirects=True,
        )
        set_cookies: List[str] = []
        if hasattr(response.raw, "headers") and hasattr(response.raw.headers, "getlist"):
            set_cookies = response.raw.headers.getlist("Set-Cookie")
        elif "Set-Cookie" in response.headers:
            set_cookies = [response.headers["Set-Cookie"]]

        return analyze_headers_dict(
            url=response.url,
            headers=dict(response.headers),
            status_code=response.status_code,
            set_cookie_headers=set_cookies,
            include_premium_checks=include_premium_checks,
        )

    except requests.exceptions.SSLError as exc:
        return {
            "success": False,
            "url": normalized_url,
            "status_code": None,
            "is_https": False,
            "raw_headers": {},
            "missing_headers": 0,
            "findings": [],
            "all_findings": [],
            "basic_findings": [],
            "premium_only_findings": [],
            "passed_checks": [],
            "error": f"TLS/SSL Certificate verification failed: {exc}",
        }
    except requests.exceptions.Timeout:
        return {
            "success": False,
            "url": normalized_url,
            "status_code": None,
            "is_https": normalized_url.startswith("https://"),
            "raw_headers": {},
            "missing_headers": 0,
            "findings": [],
            "all_findings": [],
            "basic_findings": [],
            "premium_only_findings": [],
            "passed_checks": [],
            "error": f"Connection timed out after {timeout:.0f}s while contacting {normalized_url}.",
        }
    except requests.exceptions.ConnectionError:
        return {
            "success": False,
            "url": normalized_url,
            "status_code": None,
            "is_https": normalized_url.startswith("https://"),
            "raw_headers": {},
            "missing_headers": 0,
            "findings": [],
            "all_findings": [],
            "basic_findings": [],
            "premium_only_findings": [],
            "passed_checks": [],
            "error": (
                f"Unable to reach '{normalized_url}'. The host may be unreachable, "
                "offline, or blocked by DNS/network rules."
            ),
        }
    except requests.exceptions.RequestException as exc:
        return {
            "success": False,
            "url": normalized_url,
            "status_code": None,
            "is_https": False,
            "raw_headers": {},
            "missing_headers": 0,
            "findings": [],
            "all_findings": [],
            "basic_findings": [],
            "premium_only_findings": [],
            "passed_checks": [],
            "error": f"HTTP inspection error: {exc}",
        }
