"""
CyberSentinel AI — State-Driven ReAct AI Agent (PEAS Architecture)
==================================================================
Implements an explainable autonomous security auditor following the PEAS model:
  - Performance Measure: Accurate OWASP risk classification, <10s latency,
    zero destructive side effects, transparent explainability.
  - Environment: Live HTTP web endpoints and uploaded developer/ops artifacts.
  - Actuators: Passive scanner dispatcher, ML Decision Tree Risk Classifier,
    OWASP mapper, and structured JSON report generator.
  - Sensors: HTTP response headers/status/cookies and uploaded file text streams.

Execution Flow (ReAct Loop):
  1. Perception  -> Inspect target input type, size, and user access tier.
  2. Reasoning   -> Decide which passive scanner(s) & depth to dispatch.
  3. Action      -> Execute scanners and extract the 5-dim ML feature vector.
  4. Prediction  -> Run the Decision Tree Classifier for Risk Tier & Health Score.
  5. Reporting   -> Assemble OWASP Top 10 coverage matrix & remediation playbooks.
"""

from __future__ import annotations

import time
from datetime import datetime
from typing import Any, Dict, List, Optional

from ml_model import get_risk_model
from scanners.header_scanner import analyze_headers_dict, scan_url_headers
from scanners.secret_scanner import scan_text_content
from utils.demo_data import get_demo_scenario
from utils.remediation import OWASP_TOP_10, get_relevant_playbooks

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


class CyberSentinelAgent:
    """Autonomous ReAct security auditor with full reasoning trace telemetry."""

    def __init__(self, user_tier: str = "Free") -> None:
        self.user_tier = user_tier
        self.is_premium = user_tier in ("Premium", "Admin")
        self.risk_model = get_risk_model()

    @staticmethod
    def _log_step(
        trace: List[Dict[str, Any]],
        t0: float,
        stage: str,
        thought: str,
        action: str,
        observation: str,
        status: str = "ok",
    ) -> None:
        trace.append(
            {
                "stage": stage,
                "timestamp_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "thought": thought,
                "action": action,
                "observation": observation,
                "status": status,
            }
        )

    @staticmethod
    def _build_owasp_matrix(
        findings: List[Dict[str, Any]],
        scanned_url: bool,
        scanned_file: bool,
        is_log_file: bool,
    ) -> List[Dict[str, Any]]:
        """Map findings onto all 10 OWASP categories, honestly marking passive N/A."""
        by_owasp: Dict[str, List[Dict[str, Any]]] = {}
        for f in findings:
            by_owasp.setdefault(f["owasp_id"], []).append(f)

        score_map = {"Pass": 100, "Warning": 55, "Fail": 18, "N/A (Passive)": 40}
        matrix: List[Dict[str, Any]] = []

        for cat in OWASP_TOP_10:
            cid = cat["id"]
            cat_findings = by_owasp.get(cid, [])

            in_scope = (scanned_url and cat["passive_url"]) or (
                scanned_file and cat["passive_file"]
            )
            if cid == "A06" and not scanned_url and not cat_findings:
                in_scope = False
            if cid == "A09" and not scanned_file and not cat_findings:
                in_scope = False

            if not in_scope and not cat_findings:
                status = "N/A (Passive)"
            elif not cat_findings:
                status = "Pass"
            else:
                sevs = {f["severity"] for f in cat_findings}
                status = "Fail" if ("Critical" in sevs or "High" in sevs) else "Warning"

            scope_note = cat["scope_note"]
            if cid == "A09" and scanned_file and not is_log_file and not cat_findings:
                scope_note = (
                    "Passive text inspection clean; full monitoring audit requires live SIEM review."
                )

            matrix.append(
                {
                    "id": cid,
                    "name": cat["name"],
                    "short_name": cat["short_name"],
                    "status": status,
                    "score": score_map[status],
                    "issue_count": len(cat_findings),
                    "scope_note": scope_note,
                }
            )
        return matrix

    def run_audit(
        self,
        target_url: Optional[str] = None,
        file_name: Optional[str] = None,
        file_content: Optional[str] = None,
        demo_scenario_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Execute a complete 5-stage ReAct audit and return a JSON-ready report."""
        t0 = time.perf_counter()
        trace: List[Dict[str, Any]] = []
        timestamp_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # 1. PERCEPTION
        scenario = get_demo_scenario(demo_scenario_id) if demo_scenario_id else None
        if scenario:
            if scenario["mode"] == "url":
                target_url = scenario["target_display"]
            else:
                file_name = scenario["file_name"]
                file_content = scenario["file_content"]

        has_url = bool(target_url and target_url.strip())
        has_file = bool(file_content is not None and file_name)

        if not has_url and not has_file:
            self._log_step(
                trace,
                t0,
                stage="Perception",
                thought="No URL or uploaded file was provided to the agent sensors.",
                action="ValidateInputSensors()",
                observation="Halted gracefully: provide a URL, file upload, or demo scenario.",
                status="error",
            )
            return {
                "success": False,
                "error": "Please enter a target URL, upload a file, or select one of the 5 Demo Scenarios.",
                "target_display": "No Target",
                "scan_type": "none",
                "tier": self.user_tier,
                "is_premium": self.is_premium,
                "timestamp": timestamp_str,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "reasoning_trace": trace,
            }

        if has_url and has_file:
            scan_type = "hybrid"
            target_display = f"{target_url.strip()} + {file_name}"
        elif has_url:
            scan_type = "url"
            target_display = target_url.strip()
        else:
            scan_type = "file"
            target_display = str(file_name)

        source_note = (
            f"Demo Scenario '{scenario['label']}'"
            if scenario
            else f"Live User Input ({scan_type.upper()})"
        )
        self._log_step(
            trace,
            t0,
            stage="Perception",
            thought=(
                f"Detected {source_note} targeting '{target_display}' under "
                f"'{self.user_tier}' access tier."
            ),
            action="InspectSensorMetadata()",
            observation=(
                f"Input validated: URL={'Yes' if has_url else 'No'}, "
                f"File={'Yes (' + str(len(file_content.splitlines())) + ' lines)' if has_file and file_content else 'No'}."
            ),
        )

        # 2. REASONING
        planned_scanners: List[str] = []
        if has_url:
            planned_scanners.append(
                "Passive HTTP Header, TLS, Cookie & CORS Scanner"
                if self.is_premium
                else "Basic HTTP Header & HTTPS Scanner (Free Tier)"
            )
        if has_file:
            planned_scanners.append(
                "Deep Secret, PII & Static OWASP Pattern Scanner"
                if self.is_premium
                else "Basic Regex Secret & PII Scanner (Free Tier)"
            )

        self._log_step(
            trace,
            t0,
            stage="Reasoning",
            thought=(
                f"Selected strictly passive, non-destructive audit plan for {scan_type.upper()} target. "
                + (
                    "Full OWASP Top 10 deep inspection and AI explainability unlocked."
                    if self.is_premium
                    else "Free tier active: executing core passive checks while cataloging Pro-tier indicators."
                )
            ),
            action=f"PlanScanners({', '.join(planned_scanners)})",
            observation=f"Dispatched {len(planned_scanners)} passive scanner module(s) with read-only policy.",
        )

        # 3. ACTION
        header_res: Optional[Dict[str, Any]] = None
        secret_res: Optional[Dict[str, Any]] = None
        all_findings: List[Dict[str, Any]] = []
        visible_findings: List[Dict[str, Any]] = []
        locked_preview: List[Dict[str, str]] = []
        passed_checks: List[Dict[str, Any]] = []

        if scenario and scenario.get("simulated_error"):
            err_msg = scenario["simulated_error"]
            self._log_step(
                trace,
                t0,
                stage="Action",
                thought="Attempting passive HTTP GET handshake against target endpoint.",
                action=f"scan_url_headers('{target_display}')",
                observation=f"Graceful failure captured: {err_msg}",
                status="error",
            )
            return {
                "success": False,
                "error": err_msg,
                "target_display": target_display,
                "scan_type": scan_type,
                "tier": self.user_tier,
                "is_premium": self.is_premium,
                "timestamp": timestamp_str,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "reasoning_trace": trace,
                "demo_scenario": scenario["label"],
            }

        if has_url:
            if scenario and "simulated_http" in scenario:
                sim = scenario["simulated_http"]
                header_res = analyze_headers_dict(
                    url=sim["url"],
                    headers=sim["headers"],
                    status_code=sim["status_code"],
                    set_cookie_headers=sim.get("set_cookies", []),
                    include_premium_checks=self.is_premium,
                )
            else:
                header_res = scan_url_headers(
                    raw_url=target_url or "",
                    timeout=6.0,
                    include_premium_checks=self.is_premium,
                )

            if not header_res["success"]:
                self._log_step(
                    trace,
                    t0,
                    stage="Action",
                    thought="Passive HTTP sensor encountered a connectivity or validation issue.",
                    action=f"scan_url_headers('{target_display}')",
                    observation=f"Error: {header_res['error']}",
                    status="error",
                )
                return {
                    "success": False,
                    "error": header_res["error"],
                    "target_display": target_display,
                    "scan_type": scan_type,
                    "tier": self.user_tier,
                    "is_premium": self.is_premium,
                    "timestamp": timestamp_str,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                    "reasoning_trace": trace,
                }

            all_findings.extend(header_res["all_findings"])
            visible_findings.extend(header_res["findings"])
            if not self.is_premium:
                for lf in header_res["premium_only_findings"]:
                    locked_preview.append(
                        {
                            "severity": lf["severity"],
                            "owasp_id": lf["owasp_id"],
                            "title": lf["title"],
                        }
                    )
            passed_checks.extend(header_res["passed_checks"])

            self._log_step(
                trace,
                t0,
                stage="Action",
                thought="Inspected HTTP status, TLS scheme, security headers, cookies, CORS, and server banners.",
                action=f"HTTPHeaderScanner('{header_res['url']}')",
                observation=(
                    f"HTTP {header_res['status_code']} | HTTPS={'Yes' if header_res['is_https'] else 'No'} | "
                    f"Missing Headers={header_res['missing_headers']} | "
                    f"Total Signals={len(header_res['all_findings'])}."
                ),
            )

        if has_file:
            secret_res = scan_text_content(
                content=file_content or "",
                filename=file_name or "uploaded.txt",
                include_premium_checks=self.is_premium,
            )
            if not secret_res["success"]:
                self._log_step(
                    trace,
                    t0,
                    stage="Action",
                    thought="File sensor could not extract text content for pattern analysis.",
                    action=f"scan_text_content('{file_name}')",
                    observation=f"Error: {secret_res['error']}",
                    status="error",
                )
                return {
                    "success": False,
                    "error": secret_res["error"],
                    "target_display": target_display,
                    "scan_type": scan_type,
                    "tier": self.user_tier,
                    "is_premium": self.is_premium,
                    "timestamp": timestamp_str,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                    "reasoning_trace": trace,
                }

            all_findings.extend(secret_res["all_findings"])
            visible_findings.extend(secret_res["findings"])
            if not self.is_premium:
                for lf in secret_res["premium_only_findings"]:
                    locked_preview.append(
                        {
                            "severity": lf["severity"],
                            "owasp_id": lf["owasp_id"],
                            "title": lf["title"],
                        }
                    )
            passed_checks.extend(secret_res["passed_checks"])

            self._log_step(
                trace,
                t0,
                stage="Action",
                thought="Scanned file line-by-line for hardcoded secrets, PII exposures, and static OWASP sinks.",
                action=f"SecretAndPIIScanner('{secret_res['filename']}')",
                observation=(
                    f"Scanned {secret_res['lines_scanned']} lines | Secrets={secret_res['secrets_found']} | "
                    f"PII={secret_res['pii_found']} | Static OWASP={secret_res['static_owasp_found']} (auto-redacted)."
                ),
            )

        all_findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
        visible_findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))

        # 4. PREDICTION
        feature_vector = {
            "missing_headers": header_res["missing_headers"] if header_res else 0,
            "is_https": (1 if header_res["is_https"] else 0) if header_res else 1,
            "secrets_found": secret_res["secrets_found"] if secret_res else 0,
            "pii_found": secret_res["pii_found"] if secret_res else 0,
            "owasp_issues_count": len(all_findings),
        }
        prediction = self.risk_model.predict(feature_vector)

        self._log_step(
            trace,
            t0,
            stage="Prediction",
            thought=(
                f"Constructed 5-feature security vector {feature_vector} and invoked "
                "trained scikit-learn DecisionTreeClassifier."
            ),
            action="DecisionTreeClassifier.predict_proba(X)",
            observation=(
                f"Predicted Risk Tier: {prediction.risk_tier.upper()} | "
                f"Health Score: {prediction.health_score}/100 | "
                f"Confidence: {prediction.confidence * 100:.1f}%."
            ),
        )

        # 5. REPORTING
        is_log_file = bool(file_name and ("log" in file_name.lower()))
        owasp_matrix = self._build_owasp_matrix(
            findings=all_findings if self.is_premium else visible_findings,
            scanned_url=has_url,
            scanned_file=has_file,
            is_log_file=is_log_file,
        )
        owasp_affected = sorted({f["owasp_id"] for f in all_findings})
        playbooks = get_relevant_playbooks(
            all_findings if self.is_premium else visible_findings,
            include_snippets=self.is_premium,
        )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        self._log_step(
            trace,
            t0,
            stage="Reporting",
            thought="Mapped findings across OWASP Top 10 (A01–A10) and assembled remediation playbooks.",
            action="BuildExecutiveDashboardPayload()",
            observation=(
                f"Audit completed in {elapsed_ms:.1f} ms — {len(all_findings)} total finding(s) "
                f"across {len(owasp_affected)} OWASP categor{'y' if len(owasp_affected) == 1 else 'ies'}."
            ),
        )

        # Build severity counts for the Donut chart
        sev_counts: Dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in (all_findings if self.is_premium else visible_findings):
            sev = f.get("severity", "Info")
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

        return {
            "success": True,
            "error": None,
            "target_display": target_display,
            "scan_type": scan_type,
            "tier": self.user_tier,
            "is_premium": self.is_premium,
            "timestamp": timestamp_str,
            "elapsed_ms": elapsed_ms,
            "demo_scenario": scenario["label"] if scenario else None,
            "total_findings_count": len(all_findings),
            "locked_findings_count": len(locked_preview),
            "locked_preview": locked_preview[:5],
            "visible_findings": visible_findings,
            "passed_checks": passed_checks,
            "raw_headers": header_res["raw_headers"] if (header_res and self.is_premium) else {},
            "file_summary": (
                {
                    "filename": secret_res["filename"],
                    "lines_scanned": secret_res["lines_scanned"],
                    "secrets_found": secret_res["secrets_found"],
                    "pii_found": secret_res["pii_found"],
                    "static_owasp_found": secret_res["static_owasp_found"],
                }
                if secret_res
                else None
            ),
            "http_summary": (
                {
                    "url": header_res["url"],
                    "status_code": header_res["status_code"],
                    "is_https": header_res["is_https"],
                    "missing_headers": header_res["missing_headers"],
                }
                if header_res
                else None
            ),
            "severity_counts": sev_counts,
            "owasp_matrix": owasp_matrix,
            "owasp_affected": owasp_affected,
            "playbooks": playbooks,
            "prediction": {
                "risk_tier": prediction.risk_tier,
                "health_score": prediction.health_score,
                "confidence": prediction.confidence,
                "class_probabilities": prediction.class_probabilities,
                "feature_vector": prediction.feature_vector,
                "feature_importances": (
                    prediction.feature_importances if self.is_premium else []
                ),
                "decision_rules": prediction.decision_rules if self.is_premium else [],
                "model_accuracy": prediction.model_accuracy,
                "dataset_size": prediction.dataset_size,
            },
            "reasoning_trace": trace if self.is_premium else trace[:2],
            "full_trace_count": len(trace),
        }
