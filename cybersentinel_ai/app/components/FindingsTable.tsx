"use client";

import React, { useState } from "react";
import {
  Check,
  CheckCircle2,
  Code2,
  Copy,
  FileWarning,
  Lock,
  Server,
  ShieldCheck,
  Sparkles,
  Wrench,
} from "lucide-react";
import type { AuditReport, PlaybookItem } from "../types";

interface FindingsTableProps {
  report: AuditReport;
  isPremium: boolean;
  onUpgradeClick: () => void;
}

const SEVERITY_BADGE: Record<string, string> = {
  Critical: "border-rose-500/45 bg-rose-500/15 text-rose-300",
  High: "border-orange-500/45 bg-orange-500/15 text-orange-300",
  Medium: "border-amber-500/45 bg-amber-500/15 text-amber-300",
  Low: "border-cyan-500/45 bg-cyan-500/15 text-cyan-300",
  Info: "border-slate-600 bg-slate-700/40 text-slate-300",
};

const SEVERITY_BORDER: Record<string, string> = {
  Critical: "border-l-rose-500",
  High: "border-l-orange-500",
  Medium: "border-l-amber-500",
  Low: "border-l-cyan-400",
  Info: "border-l-indigo-500",
};

const STATUS_PILL: Record<string, string> = {
  Pass: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  Warning: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  Fail: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  "N/A (Passive)": "border-slate-700 bg-slate-800/70 text-slate-400",
};

export default function FindingsTable({
  report,
  isPremium,
  onUpgradeClick,
}: FindingsTableProps) {
  const [selectedSeverity, setSelectedSeverity] = useState<string>("All");
  const [showRawHeaders, setShowRawHeaders] = useState(false);

  const visibleFindings = report.visible_findings ?? [];
  const owaspMatrix = report.owasp_matrix ?? [];
  const lockedCount = report.locked_findings_count ?? 0;
  const lockedPreview = report.locked_preview ?? [];
  const passedChecks = report.passed_checks ?? [];
  const playbooks = report.playbooks ?? [];
  const rawHeaders = report.raw_headers ?? {};

  const filteredFindings =
    selectedSeverity === "All"
      ? visibleFindings
      : visibleFindings.filter((f) => f.severity === selectedSeverity);

  return (
    <div className="space-y-6">
      {/* 1. OWASP Top 10 (A01-A10) Grid — Pro/Admin */}
      {isPremium && owaspMatrix.length > 0 && (
        <div className="glass-card rounded-2xl p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-bold text-white">
                OWASP Top 10 (2021) Passive Audit Matrix
              </h3>
              <p className="text-xs text-slate-400">
                Categories requiring active exploitation or CI/CD access are transparently marked N/A (Passive)
              </p>
            </div>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
            {owaspMatrix.map((item) => (
              <div
                key={item.id}
                title={item.scope_note}
                className="rounded-xl border border-slate-800 bg-[#070B14]/85 p-3 transition hover:border-slate-700"
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="font-mono text-xs font-extrabold text-cyan-400">
                    {item.id}
                  </span>
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${
                      STATUS_PILL[item.status] || STATUS_PILL["N/A (Passive)"]
                    }`}
                  >
                    {item.status}
                  </span>
                </div>
                <div className="mt-2 line-clamp-2 text-xs font-semibold text-slate-100">
                  {item.name}
                </div>
                <div className="mt-1.5 text-[11px] text-slate-400">
                  {item.issue_count} finding{item.issue_count === 1 ? "" : "s"}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 2. Redacted Evidence & Findings Viewer */}
      <div className="glass-card rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-white">
              {isPremium
                ? "Redacted Evidence & Security Findings Viewer"
                : "Basic Security Findings Preview (Free Tier)"}
            </h3>
            <p className="text-xs text-slate-400">
              {isPremium
                ? "All detected secrets and PII are automatically masked before display."
                : "Showing core header/HTTPS checks and high-level secret/PII detections."}
            </p>
          </div>

          {/* Severity Filter Pills */}
          {visibleFindings.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {["All", "Critical", "High", "Medium", "Low"].map((sev) => (
                <button
                  key={sev}
                  onClick={() => setSelectedSeverity(sev)}
                  className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition ${
                    selectedSeverity === sev
                      ? "bg-indigo-600 text-white"
                      : "border border-slate-800 bg-[#070B14] text-slate-400 hover:text-white"
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Free-tier File Summary Notice */}
        {!isPremium && report.file_summary && (
          <div className="mt-4 flex items-center gap-3 rounded-xl border border-indigo-500/30 bg-indigo-500/10 px-4 py-3 text-xs text-indigo-200">
            <FileWarning className="h-4 w-4 shrink-0 text-indigo-300" />
            <span>
              Basic Regex Scan detected{" "}
              <strong>{report.file_summary.secrets_found} secret(s)</strong> and{" "}
              <strong>{report.file_summary.pii_found} PII record(s)</strong> across{" "}
              {report.file_summary.lines_scanned} lines. Upgrade to Pro for line numbers &amp; redacted snippets.
            </span>
          </div>
        )}

        {/* Findings List */}
        {filteredFindings.length === 0 && lockedCount === 0 ? (
          <div className="mt-4 flex items-center gap-3 rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-4 text-sm text-emerald-200">
            <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-400" />
            <span>
              No passive vulnerabilities or privacy exposures detected! All evaluated security controls passed.
            </span>
          </div>
        ) : (
          <div className="mt-4 space-y-3">
            {filteredFindings.map((finding) => (
              <div
                key={finding.id}
                className={`rounded-xl border border-slate-800 border-l-4 bg-[#070B14]/90 p-4 ${
                  SEVERITY_BORDER[finding.severity] || "border-l-indigo-500"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded-full border px-2.5 py-0.5 text-[10px] font-extrabold uppercase tracking-wider ${
                        SEVERITY_BADGE[finding.severity] || SEVERITY_BADGE.Info
                      }`}
                    >
                      {finding.severity}
                    </span>
                    <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-[10px] font-semibold text-slate-300">
                      {finding.owasp_name}
                    </span>
                    {finding.line_number && (
                      <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] font-bold text-cyan-300">
                        LINE {finding.line_number}
                      </span>
                    )}
                  </div>
                  <span className="font-mono text-[11px] text-slate-500">{finding.id}</span>
                </div>

                <h4 className="mt-2 text-sm font-bold text-white">{finding.title}</h4>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">
                  {finding.description}
                </p>

                <div className="mt-2.5 rounded-lg border border-slate-800 bg-[#04070E] px-3 py-2 font-mono text-xs text-sky-300 break-all">
                  {finding.evidence}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Locked Premium Findings Upsell */}
        {!isPremium && lockedCount > 0 && (
          <div className="mt-4 rounded-xl border border-dashed border-indigo-500/45 bg-gradient-to-br from-indigo-950/35 to-slate-950 p-5 text-center">
            <Lock className="mx-auto h-5 w-5 text-indigo-400" />
            <h4 className="mt-2 text-sm font-bold text-white">
              +{lockedCount} Additional Advanced OWASP Finding{lockedCount === 1 ? "" : "s"} Locked in Pro Tier
            </h4>
            <p className="mx-auto mt-1 max-w-lg text-xs text-slate-400">
              Deep passive checks detected extra risks (CORS wildcard, cookie flags, server version disclosure, or static code sinks).
            </p>
            <div className="mx-auto mt-3 max-w-lg select-none space-y-1 rounded-lg border border-slate-800 bg-[#070B14] p-3 text-left font-mono text-[11px] text-slate-400 blur-[4px]">
              {lockedPreview.map((item, idx) => (
                <div key={idx}>
                  [{item.severity}] {item.owasp_id} — {item.title}
                </div>
              ))}
            </div>
            <button
              onClick={onUpgradeClick}
              className="mt-4 inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-indigo-600 to-cyan-600 px-4 py-2 text-xs font-bold text-white shadow-lg shadow-indigo-500/25 transition hover:from-indigo-500 hover:to-cyan-500"
            >
              <Sparkles className="h-3.5 w-3.5" />
              Upgrade to Pro / Sign In
            </button>
          </div>
        )}
      </div>

      {/* 3. Actionable Remediation Playbook */}
      <div className="glass-card rounded-2xl p-5">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400">
            <Wrench className="h-4 w-4" />
          </div>
          <div>
            <h3 className="text-sm font-bold text-white">Actionable Remediation Playbook</h3>
            <p className="text-xs text-slate-400">
              Copy-paste production fixes for Nginx, Apache, Flask, Express.js &amp; .env security hygiene
            </p>
          </div>
        </div>

        {playbooks.length === 0 ? (
          <div className="mt-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-xs text-emerald-200">
            No urgent patches required — maintain automated secret scanning in CI/CD and keep TLS/HSTS certificates renewed.
          </div>
        ) : !isPremium ? (
          <div className="mt-4 space-y-3">
            <div className="space-y-1.5">
              {playbooks.slice(0, 4).map((pb) => (
                <div
                  key={pb.key}
                  className="flex items-center justify-between rounded-lg border border-slate-800 bg-[#070B14] px-3.5 py-2 text-xs"
                >
                  <span className="font-semibold text-slate-200">{pb.title}</span>
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${
                      SEVERITY_BADGE[pb.priority] || SEVERITY_BADGE.Info
                    }`}
                  >
                    {pb.priority}
                  </span>
                </div>
              ))}
            </div>
            <div className="rounded-xl border border-dashed border-indigo-500/45 bg-indigo-950/25 p-5 text-center">
              <Code2 className="mx-auto h-5 w-5 text-indigo-400" />
              <p className="mt-2 text-xs text-slate-300">
                Sign in with a Pro account to unlock copy-paste Nginx, Apache, Flask, Express.js &amp; Python remediation code.
              </p>
              <button
                onClick={onUpgradeClick}
                className="mt-3 inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-indigo-600 to-cyan-600 px-4 py-2 text-xs font-bold text-white"
              >
                <Sparkles className="h-3.5 w-3.5" />
                Unlock Remediation Snippets
              </button>
            </div>
          </div>
        ) : (
          <div className="mt-4 space-y-4">
            {playbooks.map((pb) => (
              <PlaybookCard key={pb.key} playbook={pb} />
            ))}
          </div>
        )}
      </div>

      {/* 4. Passed Security Controls & Raw HTTP Telemetry */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="glass-card rounded-2xl p-5">
          <h4 className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-emerald-400">
            <CheckCircle2 className="h-4 w-4" />
            Passed Security Controls ({passedChecks.length})
          </h4>
          {passedChecks.length === 0 ? (
            <p className="mt-3 text-xs text-slate-500">No passive controls passed on this target.</p>
          ) : (
            <ul className="mt-3 space-y-2">
              {passedChecks.map((chk, idx) => (
                <li
                  key={idx}
                  className="rounded-lg border border-slate-800/80 bg-[#070B14]/70 px-3 py-2 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-200">{chk.check}</span>
                    <span className="font-mono text-[10px] text-emerald-400">{chk.owasp_id}</span>
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-400">{chk.detail}</p>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* Raw HTTP Headers Inspector (Premium) */}
        <div className="glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between">
            <h4 className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-cyan-400">
              <Server className="h-4 w-4" />
              Captured HTTP Response Headers
            </h4>
            {isPremium && Object.keys(rawHeaders).length > 0 && (
              <button
                onClick={() => setShowRawHeaders((p) => !p)}
                className="text-xs font-semibold text-indigo-400 hover:text-indigo-300"
              >
                {showRawHeaders ? "Hide" : `Show (${Object.keys(rawHeaders).length})`}
              </button>
            )}
          </div>
          {!isPremium ? (
            <p className="mt-3 text-xs text-slate-500">
              🔒 Raw HTTP header telemetry is available in Pro Auditor mode.
            </p>
          ) : Object.keys(rawHeaders).length === 0 ? (
            <p className="mt-3 text-xs text-slate-500">
              No HTTP headers captured (file-only scan).
            </p>
          ) : showRawHeaders ? (
            <div className="mt-3 max-h-56 overflow-y-auto rounded-lg border border-slate-800 bg-[#04070E] p-3 font-mono text-[11px]">
              {Object.entries(rawHeaders).map(([k, v]) => (
                <div key={k} className="border-b border-slate-800/60 py-1 last:border-0">
                  <span className="text-cyan-300">{k}:</span>{" "}
                  <span className="text-slate-300 break-all">{v}</span>
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-3 text-xs text-slate-400">
              Captured {Object.keys(rawHeaders).length} read-only response headers. Click Show to inspect.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}

function PlaybookCard({ playbook }: { playbook: PlaybookItem }) {
  const stackKeys = Object.keys(playbook.snippets);
  const [activeStack, setActiveStack] = useState(stackKeys[0] || "");
  const [copied, setCopied] = useState(false);

  const code = playbook.snippets[activeStack] || "";

  async function copySnippet() {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard fallback ignored silently
    }
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-[#070B14]/90 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h4 className="text-sm font-bold text-white">{playbook.title}</h4>
          <p className="mt-0.5 text-xs text-slate-400">{playbook.summary}</p>
        </div>
        <div className="flex items-center gap-1.5">
          <span
            className={`rounded-full border px-2.5 py-0.5 text-[10px] font-extrabold uppercase ${
              SEVERITY_BADGE[playbook.priority] || SEVERITY_BADGE.Info
            }`}
          >
            {playbook.priority}
          </span>
          <span className="rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-[10px] text-slate-300">
            {playbook.owasp}
          </span>
        </div>
      </div>

      {stackKeys.length > 0 && (
        <div className="mt-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-1.5">
              {stackKeys.map((stack) => (
                <button
                  key={stack}
                  onClick={() => setActiveStack(stack)}
                  className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition ${
                    activeStack === stack
                      ? "bg-indigo-600 text-white"
                      : "border border-slate-800 bg-slate-900 text-slate-400 hover:text-white"
                  }`}
                >
                  {stack}
                </button>
              ))}
            </div>
            <button
              onClick={copySnippet}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-[11px] font-semibold text-slate-200 transition hover:bg-slate-700"
            >
              {copied ? (
                <>
                  <Check className="h-3 w-3 text-emerald-400" /> Copied
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" /> Copy Fix
                </>
              )}
            </button>
          </div>
          <pre className="mt-2 overflow-x-auto rounded-lg border border-slate-800 bg-[#04070E] p-3 font-mono text-xs text-emerald-300">
            <code>{code}</code>
          </pre>
        </div>
      )}
    </div>
  );
}
