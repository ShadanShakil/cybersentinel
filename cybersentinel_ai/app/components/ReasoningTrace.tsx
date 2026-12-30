"use client";

import React from "react";
import {
  AlertCircle,
  ArrowRight,
  Brain,
  CheckCircle2,
  Cpu,
  Eye,
  FileBarChart,
  Lock,
  Sparkles,
  Wrench,
} from "lucide-react";
import type { AuditReport } from "../types";

interface ReasoningTraceProps {
  report: AuditReport;
  isPremium: boolean;
  onUpgradeClick: () => void;
}

const STAGE_ICON: Record<string, React.ReactNode> = {
  Perception: <Eye className="h-4 w-4 text-cyan-300" />,
  Reasoning: <Brain className="h-4 w-4 text-indigo-300" />,
  Action: <Wrench className="h-4 w-4 text-amber-300" />,
  Prediction: <Cpu className="h-4 w-4 text-violet-300" />,
  Reporting: <FileBarChart className="h-4 w-4 text-emerald-300" />,
};

export default function ReasoningTrace({
  report,
  isPremium,
  onUpgradeClick,
}: ReasoningTraceProps) {
  const steps = report.reasoning_trace ?? [];
  const totalSteps = report.full_trace_count ?? steps.length;
  const isTruncated = !isPremium && report.success && totalSteps > steps.length;

  return (
    <div className="space-y-5">
      {/* PEAS & ReAct Pipeline Overview */}
      <div className="glass-card rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-white">
              Autonomous ReAct Agent Trace (PEAS Framework)
            </h3>
            <p className="text-xs text-slate-400">
              Transparent step-by-step telemetry of Perception, Reasoning, Passive Action, ML Prediction &amp; Reporting
            </p>
          </div>
          <span className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 font-mono text-xs text-cyan-300">
            Total Latency: {report.elapsed_ms.toFixed(1)} ms
          </span>
        </div>

        {/* 5-Stage Visual Stepper */}
        <div className="mt-4 flex flex-wrap items-center gap-2 text-[11px] font-semibold">
          {["Perception", "Reasoning", "Action", "Prediction", "Reporting"].map((stage, i, arr) => (
            <React.Fragment key={stage}>
              <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-700/80 bg-[#070B14] px-3 py-1 text-slate-200">
                <span className="text-indigo-400">{i + 1}.</span> {stage}
              </span>
              {i < arr.length - 1 && <ArrowRight className="h-3.5 w-3.5 text-slate-600" />}
            </React.Fragment>
          ))}
        </div>
      </div>

      {/* Vertical Timeline */}
      <div className="relative space-y-3.5 pl-4 before:absolute before:bottom-3 before:left-[15px] before:top-3 before:w-[2px] before:bg-gradient-to-b before:from-indigo-500/70 before:via-cyan-500/50 before:to-emerald-500/40">
        {steps.map((step, idx) => {
          const isError = step.status === "error";
          return (
            <div
              key={idx}
              className={`relative ml-4 rounded-2xl border p-4 transition ${
                isError
                  ? "border-rose-500/45 bg-rose-950/20"
                  : "border-slate-800 bg-[#0F172A]/90 hover:border-indigo-500/40"
              }`}
            >
              {/* Timeline dot */}
              <div
                className={`absolute -left-[29px] top-5 flex h-6 w-6 items-center justify-center rounded-full border ${
                  isError
                    ? "border-rose-500 bg-rose-950 text-rose-400"
                    : "border-indigo-500/60 bg-[#0B1120] text-indigo-300"
                }`}
              >
                {isError ? (
                  <AlertCircle className="h-3.5 w-3.5" />
                ) : (
                  STAGE_ICON[step.stage] ?? <CheckCircle2 className="h-3.5 w-3.5" />
                )}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded-md bg-indigo-500/20 px-2 py-0.5 text-[11px] font-extrabold uppercase tracking-wider text-indigo-300">
                    Step {idx + 1} &bull; {step.stage}
                  </span>
                  <code className="rounded bg-[#070B14] px-2 py-0.5 font-mono text-[11px] text-slate-300">
                    {step.action}
                  </code>
                </div>
                <span className="font-mono text-xs font-semibold text-cyan-300">
                  +{step.timestamp_ms.toFixed(1)} ms
                </span>
              </div>

              <div className="mt-3 space-y-1.5 text-xs leading-relaxed">
                <p className="text-slate-200">
                  <span className="font-bold text-indigo-300">Thought: </span>
                  {step.thought}
                </p>
                <p className="text-slate-400">
                  <span className={`font-bold ${isError ? "text-rose-400" : "text-emerald-400"}`}>
                    Observation:{" "}
                  </span>
                  {step.observation}
                </p>
              </div>
            </div>
          );
        })}
      </div>

      {/* Free Tier Upsell for Remaining Trace Steps */}
      {isTruncated && (
        <div className="rounded-2xl border border-dashed border-indigo-500/45 bg-gradient-to-br from-indigo-950/35 to-slate-950 p-6 text-center">
          <Lock className="mx-auto h-6 w-6 text-indigo-400" />
          <h4 className="mt-2 text-sm font-bold text-white">
            +{totalSteps - steps.length} Deeper ReAct Trace Steps Locked (Action, ML Prediction &amp; Confidence)
          </h4>
          <p className="mx-auto mt-1 max-w-lg text-xs text-slate-400">
            Upgrade to a Pro Auditor or Admin account to inspect exact scanner dispatches, the 5-feature ML vector,
            and Decision Tree confidence telemetry.
          </p>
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
  );
}
