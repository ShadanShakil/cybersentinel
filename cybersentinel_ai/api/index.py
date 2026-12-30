"""
CyberSentinel AI — FastAPI Serverless Entrypoint
================================================
Mounted under `/api/*` via `vercel.json` for zero-config Vercel deployment
and runnable locally with:
    uvicorn api.index:app --reload --port 8000
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

# Ensure sibling imports (`agent`, `auth`, `ml_model`, `scanners`, `utils`) work
# both on Vercel's serverless Python runner and when launched from repo root.
API_DIR = str(Path(__file__).resolve().parent)
if API_DIR not in sys.path:
    sys.path.insert(0, API_DIR)

from fastapi import Depends, FastAPI, HTTPException, Request, Response  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import PlainTextResponse  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402

from agent import CyberSentinelAgent  # noqa: E402
from auth import (  # noqa: E402
    SESSION_COOKIE_NAME,
    add_user_account,
    authenticate_user,
    delete_user_account,
    get_demo_credentials,
    get_effective_tier,
    list_managed_users,
    reset_demo_accounts,
    toggle_user_status,
    toggle_user_tier,
    verify_session_token,
)
from ml_model import get_risk_model  # noqa: E402
from utils.demo_data import list_demo_summaries  # noqa: E402
from utils.remediation import (  # noqa: E402
    build_csv_findings,
    build_html_report,
    build_markdown_report,
)

app = FastAPI(
    title="CyberSentinel AI API",
    description="Autonomous Digital Security & Privacy Auditor — ReAct Agent + Explainable ML",
    version="2.0.0",
)

# Enable CORS for seamless Next.js frontend & cross-origin preview deployments
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Request / Response Schemas (Pydantic)
# ---------------------------------------------------------------------------
class AuditRequest(BaseModel):
    target_url: Optional[str] = Field(default=None, description="Target URL for passive HTTP check")
    file_name: Optional[str] = Field(default=None, description="Uploaded filename (.env, .py, .log, etc.)")
    file_content: Optional[str] = Field(default=None, description="Plaintext file content to scan")
    demo_scenario_id: Optional[str] = Field(default=None, description="One of the 5 demo scenario IDs")


class LoginRequest(BaseModel):
    email: str
    password: str


class CreateUserRequest(BaseModel):
    email: str
    name: str
    password: str
    tier: str = "Premium"
    role: str = "User"


class ExportRequest(BaseModel):
    format: str = Field(default="html", description="html, markdown, or csv")
    report: Dict[str, Any]


# ---------------------------------------------------------------------------
# Session Extraction Dependencies
# ---------------------------------------------------------------------------
def get_optional_user(request: Request) -> Optional[Dict[str, Any]]:
    """Extract authenticated user from Authorization Bearer header or HttpOnly cookie."""
    auth_header = request.headers.get("Authorization", "")
    token: Optional[str] = None
    if auth_header.lower().startswith("bearer "):
        token = auth_header.split(" ", 1)[1].strip()
    if not token:
        token = request.cookies.get(SESSION_COOKIE_NAME)
    return verify_session_token(token)


def require_admin(user: Optional[Dict[str, Any]] = Depends(get_optional_user)) -> Dict[str, Any]:
    """Protect privileged Admin endpoints."""
    if not user or user.get("role") != "Admin":
        raise HTTPException(status_code=403, detail="Admin privileges required.")
    return user


# ---------------------------------------------------------------------------
# Core Health & Demo Discovery Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health_check() -> Dict[str, Any]:
    model = get_risk_model()
    return {
        "status": "ok",
        "service": "CyberSentinel AI FastAPI",
        "ml_model": "DecisionTreeClassifier",
        "ml_accuracy": round(model.test_accuracy, 4),
        "dataset_size": len(model.dataset),
    }


@app.get("/api/demos")
def get_demos() -> Dict[str, Any]:
    return {"scenarios": list_demo_summaries()}


# ---------------------------------------------------------------------------
# Main Autonomous ReAct Security Audit Endpoint
# ---------------------------------------------------------------------------
@app.post("/api/audit")
def run_security_audit(
    payload: AuditRequest,
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    tier = get_effective_tier(user)
    agent = CyberSentinelAgent(user_tier=tier)
    return agent.run_audit(
        target_url=payload.target_url,
        file_name=payload.file_name,
        file_content=payload.file_content,
        demo_scenario_id=payload.demo_scenario_id,
    )


# ---------------------------------------------------------------------------
# Authentication & Freemium Tier Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/auth/me")
def get_current_session(
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    tier = get_effective_tier(user)
    return {
        "authenticated": user is not None,
        "tier": tier,
        "is_premium": tier in ("Premium", "Admin"),
        "is_admin": tier == "Admin",
        "user": user,
    }


@app.get("/api/auth/demo-credentials")
def list_demo_creds() -> Dict[str, Any]:
    return {"accounts": get_demo_credentials()}


@app.post("/api/auth/login")
def login_endpoint(payload: LoginRequest, response: Response) -> Dict[str, Any]:
    ok, msg, user, token = authenticate_user(payload.email, payload.password)
    if not ok or not user or not token:
        raise HTTPException(status_code=401, detail=msg)

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 12,
        path="/",
    )
    tier = get_effective_tier(user)
    return {
        "success": True,
        "message": msg,
        "token": token,
        "tier": tier,
        "is_premium": tier in ("Premium", "Admin"),
        "is_admin": tier == "Admin",
        "user": user,
    }


@app.post("/api/auth/logout")
def logout_endpoint(response: Response) -> Dict[str, Any]:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"success": True, "message": "Signed out. Returned to Free Demo tier."}


# ---------------------------------------------------------------------------
# Privileged Admin Account Management Endpoints
# ---------------------------------------------------------------------------
@app.get("/api/admin/users")
def admin_list_users(_: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    return {"users": list_managed_users()}


@app.post("/api/admin/users")
def admin_create_user(
    payload: CreateUserRequest,
    _: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    ok, msg, users = add_user_account(
        email=payload.email,
        password=payload.password,
        name=payload.name,
        tier=payload.tier,
        role=payload.role,
    )
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"success": True, "message": msg, "users": users}


@app.patch("/api/admin/users/{email:path}/tier")
def admin_toggle_tier(
    email: str,
    _: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    ok, msg, users = toggle_user_tier(email)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"success": True, "message": msg, "users": users}


@app.patch("/api/admin/users/{email:path}/status")
def admin_toggle_status(
    email: str,
    _: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    ok, msg, users = toggle_user_status(email)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"success": True, "message": msg, "users": users}


@app.delete("/api/admin/users/{email:path}")
def admin_delete_user(
    email: str,
    _: Dict[str, Any] = Depends(require_admin),
) -> Dict[str, Any]:
    ok, msg, users = delete_user_account(email)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"success": True, "message": msg, "users": users}


@app.post("/api/admin/users/reset")
def admin_reset_users(_: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    users = reset_demo_accounts()
    return {"success": True, "message": "Restored default demo accounts.", "users": users}


# ---------------------------------------------------------------------------
# Executive Report Export Endpoint (Pro / Admin Only)
# ---------------------------------------------------------------------------
@app.post("/api/report/export")
def export_report(
    payload: ExportRequest,
    user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Response:
    tier = get_effective_tier(user)
    if tier not in ("Premium", "Admin"):
        raise HTTPException(
            status_code=403,
            detail="Pro or Admin tier required to export executive audit reports.",
        )

    fmt = payload.format.lower().strip()
    if fmt == "html":
        return PlainTextResponse(
            content=build_html_report(payload.report),
            media_type="text/html",
        )
    if fmt in ("md", "markdown"):
        return PlainTextResponse(
            content=build_markdown_report(payload.report),
            media_type="text/markdown",
        )
    if fmt == "csv":
        return PlainTextResponse(
            content=build_csv_findings(payload.report),
            media_type="text/csv",
        )
    raise HTTPException(status_code=400, detail="Unsupported export format. Use html, markdown, or csv.")
