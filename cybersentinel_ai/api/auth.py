"""
CyberSentinel AI — Freemium Auth, Signed Session Helper & Admin Manager
=======================================================================
Provides:
  1. Hardcoded Demo Accounts (clearly documented in one place for evaluators).
  2. Stateless HMAC-SHA256 JWT-style signed session tokens (works both via
     HttpOnly cookie and Authorization: Bearer header across Vercel serverless).
  3. Real-time Admin account management (toggle Free <-> Premium, Active <->
     Suspended, add new users, delete/reset) backed by in-memory state +
     writable JSON persistence (/tmp on serverless or api/users.json locally).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Secret key for HMAC-SHA256 session tokens (override with AUTH_SECRET env var in prod)
SESSION_SECRET = os.environ.get("CYBERSENTINEL_AUTH_SECRET", "cybersentinel-demo-hmac-key-2026")
SESSION_COOKIE_NAME = "cs_session"
TOKEN_TTL_SECONDS = 60 * 60 * 12  # 12 hours

# ---------------------------------------------------------------------------
# Hardcoded Demo Credentials (Clearly Documented in One Place for Evaluators)
# ---------------------------------------------------------------------------
DEFAULT_ACCOUNTS: List[Dict[str, Any]] = [
    {
        "email": "admin@cybersentinel.ai",
        "password": "Admin@123",
        "name": "Alex Rivera",
        "role": "Admin",
        "tier": "Premium",
        "status": "Active",
        "created_at": "2026-01-10",
    },
    {
        "email": "pro@cybersentinel.ai",
        "password": "Pro@123",
        "name": "Sarah Chen",
        "role": "User",
        "tier": "Premium",
        "status": "Active",
        "created_at": "2026-02-14",
    },
    {
        "email": "analyst@cybersentinel.ai",
        "password": "Analyst@123",
        "name": "Omar Farooq",
        "role": "User",
        "tier": "Premium",
        "status": "Active",
        "created_at": "2026-03-05",
    },
    {
        "email": "starter@cybersentinel.ai",
        "password": "Free@123",
        "name": "Maya Patel",
        "role": "User",
        "tier": "Free",
        "status": "Active",
        "created_at": "2026-04-01",
    },
]

# Writable JSON storage path (Vercel uses /tmp; local dev uses api/users.json)
_IS_VERCEL = bool(os.environ.get("VERCEL"))
USERS_DB_PATH = (
    Path(tempfile.gettempdir()) / "cybersentinel_users.json"
    if _IS_VERCEL
    else Path(__file__).resolve().parent / "users.json"
)

# In-memory cache fallback if filesystem is unavailable
_MEMORY_USERS: Optional[List[Dict[str, Any]]] = None


def _load_users() -> List[Dict[str, Any]]:
    global _MEMORY_USERS
    if USERS_DB_PATH.exists():
        try:
            data = json.loads(USERS_DB_PATH.read_text(encoding="utf-8"))
            if isinstance(data, list) and data:
                _MEMORY_USERS = data
                return [dict(u) for u in data]
        except (OSError, json.JSONDecodeError):
            pass

    if _MEMORY_USERS is not None:
        return [dict(u) for u in _MEMORY_USERS]

    seed = [dict(u) for u in DEFAULT_ACCOUNTS]
    _save_users(seed)
    return seed


def _save_users(users: List[Dict[str, Any]]) -> None:
    global _MEMORY_USERS
    _MEMORY_USERS = [dict(u) for u in users]
    try:
        USERS_DB_PATH.write_text(json.dumps(users, indent=2), encoding="utf-8")
    except OSError:
        # Silently rely on in-memory store if running on a read-only filesystem
        pass


def sanitize_user(user: Dict[str, Any]) -> Dict[str, Any]:
    """Strip password before returning a user object to the frontend."""
    return {
        "email": user["email"],
        "name": user["name"],
        "role": user["role"],
        "tier": user["tier"],
        "status": user["status"],
        "created_at": user.get("created_at", ""),
    }


def get_demo_credentials() -> List[Dict[str, str]]:
    """Return evaluator quick-access demo credentials."""
    return [
        {
            "email": u["email"],
            "password": u["password"],
            "name": u["name"],
            "role": u["role"],
            "tier": u["tier"],
        }
        for u in DEFAULT_ACCOUNTS
    ]


# ---------------------------------------------------------------------------
# JWT-Style HMAC-SHA256 Token Sign / Verify (Zero External Crypto Deps)
# ---------------------------------------------------------------------------
def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def create_session_token(user: Dict[str, Any]) -> str:
    """Create a signed JWT-style token encoding the authenticated user claims."""
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    payload_obj = {
        "email": user["email"],
        "name": user["name"],
        "role": user["role"],
        "tier": user["tier"],
        "exp": int(time.time()) + TOKEN_TTL_SECONDS,
    }
    payload = _b64url_encode(json.dumps(payload_obj).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(SESSION_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


def verify_session_token(token: Optional[str]) -> Optional[Dict[str, Any]]:
    """
    Verify token signature & expiry, then reconcile against the live user store
    so Admin Free/Premium or Active/Suspended toggles take effect immediately.
    """
    if not token or token.count(".") != 2:
        return None
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(
            SESSION_SECRET.encode("utf-8"), signing_input, hashlib.sha256
        ).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None

        claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if int(claims.get("exp", 0)) < int(time.time()):
            return None

        # Reconcile with live store for immediate Admin updates
        email = str(claims.get("email", "")).lower()
        for live in _load_users():
            if live["email"].lower() == email:
                if live.get("status") != "Active":
                    return None
                return sanitize_user(live)

        # Fallback to signed claims if a serverless instance cold-started after creation
        return {
            "email": claims["email"],
            "name": claims.get("name", "User"),
            "role": claims.get("role", "User"),
            "tier": claims.get("tier", "Free"),
            "status": "Active",
            "created_at": "",
        }
    except Exception:
        return None


def authenticate_user(email: str, password: str) -> Tuple[bool, str, Optional[Dict[str, Any]], Optional[str]]:
    """Validate credentials and return (ok, message, sanitized_user, token)."""
    cleaned = email.strip().lower()
    if not cleaned or not password:
        return False, "Please enter both email and password.", None, None

    for user in _load_users():
        if user["email"].lower() == cleaned:
            if user["password"] != password:
                return False, "Incorrect password. Check Demo Credentials for quick access.", None, None
            if user.get("status") != "Active":
                return False, "This account has been suspended by an Administrator.", None, None
            clean_u = sanitize_user(user)
            token = create_session_token(user)
            return True, f"Signed in as {user['name']} ({user['tier']} Access).", clean_u, token

    return False, "No account found for that email address.", None, None


def get_effective_tier(user: Optional[Dict[str, Any]]) -> str:
    """Resolve effective tier: 'Admin', 'Premium', or 'Free'."""
    if not user:
        return "Free"
    if user.get("role") == "Admin":
        return "Admin"
    return user.get("tier", "Free")


# ---------------------------------------------------------------------------
# Admin Account Manager Operations
# ---------------------------------------------------------------------------
def list_managed_users() -> List[Dict[str, Any]]:
    return [sanitize_user(u) for u in _load_users()]


def toggle_user_tier(email: str) -> Tuple[bool, str, List[Dict[str, Any]]]:
    users = _load_users()
    for user in users:
        if user["email"].lower() == email.strip().lower():
            if user["role"] == "Admin":
                return False, "Primary Admin accounts must retain Premium access.", [sanitize_user(u) for u in users]
            user["tier"] = "Free" if user["tier"] == "Premium" else "Premium"
            _save_users(users)
            return True, f"Updated {user['email']} to {user['tier']} tier.", [sanitize_user(u) for u in users]
    return False, "Account not found.", [sanitize_user(u) for u in users]


def toggle_user_status(email: str) -> Tuple[bool, str, List[Dict[str, Any]]]:
    users = _load_users()
    for user in users:
        if user["email"].lower() == email.strip().lower():
            if user["role"] == "Admin":
                return False, "Cannot suspend the primary Admin account.", [sanitize_user(u) for u in users]
            user["status"] = "Suspended" if user["status"] == "Active" else "Active"
            _save_users(users)
            return True, f"Set {user['email']} status to {user['status']}.", [sanitize_user(u) for u in users]
    return False, "Account not found.", [sanitize_user(u) for u in users]


def add_user_account(
    email: str,
    password: str,
    name: str,
    tier: str = "Premium",
    role: str = "User",
) -> Tuple[bool, str, List[Dict[str, Any]]]:
    users = _load_users()
    cleaned = email.strip().lower()
    if not cleaned or "@" not in cleaned:
        return False, "Please provide a valid email address.", [sanitize_user(u) for u in users]
    if len(password.strip()) < 6:
        return False, "Password must be at least 6 characters.", [sanitize_user(u) for u in users]
    if any(u["email"].lower() == cleaned for u in users):
        return False, f"An account with email '{cleaned}' already exists.", [sanitize_user(u) for u in users]

    normalized_role = "Admin" if role == "Admin" else "User"
    normalized_tier = "Premium" if normalized_role == "Admin" or tier == "Premium" else "Free"
    users.append(
        {
            "email": cleaned,
            "password": password.strip(),
            "name": name.strip() or cleaned.split("@")[0].title(),
            "role": normalized_role,
            "tier": normalized_tier,
            "status": "Active",
            "created_at": datetime.now().strftime("%Y-%m-%d"),
        }
    )
    _save_users(users)
    return True, f"Provisioned {normalized_tier} account for {cleaned}.", [sanitize_user(u) for u in users]


def delete_user_account(email: str) -> Tuple[bool, str, List[Dict[str, Any]]]:
    users = _load_users()
    for idx, user in enumerate(users):
        if user["email"].lower() == email.strip().lower():
            if user["role"] == "Admin":
                return False, "Primary Admin account cannot be deleted.", [sanitize_user(u) for u in users]
            users.pop(idx)
            _save_users(users)
            return True, f"Removed account {email}.", [sanitize_user(u) for u in users]
    return False, "Account not found.", [sanitize_user(u) for u in users]


def reset_demo_accounts() -> List[Dict[str, Any]]:
    seed = [dict(u) for u in DEFAULT_ACCOUNTS]
    _save_users(seed)
    return [sanitize_user(u) for u in seed]
