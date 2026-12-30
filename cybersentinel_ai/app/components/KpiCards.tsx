"use client";

import React from "react";
import { Activity, AlertTriangle, Clock, ShieldAlert, ShieldCheck } from "lucide-react";
import type { AuditReport } from "../types";

interface KpiCardsProps {
  report: AuditReport;
}

export default function KpiCards({ report }: KpiCardsProps) {
  const pred = report.prediction;
  if (!pred) return null;

  const riskTier = pred.risk_tier;
  const scoreColor =
    riskTier === "Low"
      ? "text-emerald-400"
      : riskTier === "Medium"
      ? "text-amber-400"
      : "text-rose-400";

  const riskPill =
    riskTier === "Low"
      ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
      : riskTier === "Medium"
      ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
      : "border-rose-500/40 bg-rose-500/15 text-rose-300";

  const totalFindings = report.total_findings_count ?? report.visible_findings?.length ?? 0;
  const visibleCount = report.visible_findings?.length ?? 0;
  const lockedCount = report.locked_findings_count ?? 0;
  const owaspCount = report.owasp_affected?.length ?? 0;

  const latencyDisplay =
    report.elapsed_ms < 1000
      ? `${report.elapsed_ms.toFixed(0)} ms`
      : `${(report.elapsed_ms / 1000).toFixed(2)} s`;

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
      {/* KPI 1: Health Score */}
      <div className="glass-card rounded-2xl p-5 transition hover:border-indigo-500/40">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
            Security Health Score
          </span>
          <Activity className={`h-4 w-4 ${scoreColor}`} />
        </div>
        <div className="mt-3 flex items-baseline gap-1.5">
          <span className={`text-3xl font-extrabold tracking-tight ${scoreColor}`}>
            {pred.health_score}
          </span>
          <span className="text-sm font-semibold text-slate-500">/ 100</span>
        </div>
        <p className="mt-1.5 text-xs text-slate-400">
          ML-calibrated passive security index
        </p>
      </div>

      {/* KPI 2: Predicted Risk Tier */}
      <div className="glass-card rounded-2xl p-5 transition hover:border-indigo-500/40">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
            Predicted Risk Tier
          </span>
          {riskTier === "Low" ? (
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
          ) : (
            <ShieldAlert className={`h-4 w-4 ${scoreColor}`} />
          )}
        </div>
        <div className="mt-3">
          <span
            className={`inline-flex items-center rounded-full border px-3 py-1 text-xs font-extrabold tracking-wider ${riskPill}`}
          >
            {riskTier.toUpperCase()} RISK
          </span>
        </div>
        <p className="mt-2 text-xs text-slate-400">
          Decision Tree confidence:{" "}
          <span className="font-semibold text-slate-200">
            {(pred.confidence * 100).toFixed(1)}%
          </span>
        </p>
      </div>

      {/* KPI 3: Total Findings & OWASP Categories */}
      <div className="glass-card rounded-2xl p-5 transition hover:border-indigo-500/40">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
            Findings Detected
          </span>
          <AlertTriangle className="h-4 w-4 text-amber-400" />
        </div>
        <div className="mt-3 text-3xl font-extrabold tracking-tight text-white">
          {totalFindings}
        </div>
        <p className="mt-1.5 text-xs text-slate-400">
          {report.is_premium
            ? `${owaspCount} OWASP categor${owaspCount === 1 ? "y" : "ies"} impacted`
            : `${visibleCount} basic shown • ${lockedCount} Pro locked`}
        </p>
      </div>

      {/* KPI 4: Execution Time */}
      <div className="glass-card rounded-2xl p-5 transition hover:border-indigo-500/40">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
            Audit Execution Time
          </span>
          <Clock className="h-4 w-4 text-cyan-400" />
        </div>
        <div className="mt-3 text-3xl font-extrabold tracking-tight text-cyan-300">
          {latencyDisplay}
        </div>
        <p className="mt-1.5 text-xs text-slate-400">
          SLA target &lt; 10s &bull; Strictly passive
        </p>
      </div>
    </div>
  );
}
