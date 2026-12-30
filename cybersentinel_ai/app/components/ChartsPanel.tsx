"use client";

import React, { useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  PolarAngleAxis,
  PolarGrid,
  PolarRadiusAxis,
  Radar,
  RadarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Brain, Lock, Sparkles } from "lucide-react";
import type { AuditReport } from "../types";

interface ChartsPanelProps {
  report: AuditReport;
  isPremium: boolean;
  onUpgradeClick: () => void;
}

const SEVERITY_COLORS: Record<string, string> = {
  Critical: "#EF4444",
  High: "#F97316",
  Medium: "#F59E0B",
  Low: "#22D3EE",
  Info: "#6366F1",
};

const STATUS_COLORS: Record<string, string> = {
  Pass: "#10B981",
  Warning: "#F59E0B",
  Fail: "#EF4444",
  "N/A (Passive)": "#475569",
};

export default function ChartsPanel({
  report,
  isPremium,
  onUpgradeClick,
}: ChartsPanelProps) {
  const [owaspChartType, setOwaspChartType] = useState<"bar" | "radar">("bar");

  const pred = report.prediction;
  if (!pred) return null;

  // 1. Health Gauge data (semicircle arc using Recharts PieChart)
  const score = pred.health_score;
  const gaugeColor =
    pred.risk_tier === "Low"
      ? "#10B981"
      : pred.risk_tier === "Medium"
      ? "#F59E0B"
      : "#EF4444";
  const gaugeData = [
    { name: "Score", value: score },
    { name: "Remaining", value: Math.max(0, 100 - score) },
  ];

  // 2. Severity Donut data
  const sevCounts = report.severity_counts ?? {};
  const activeSeverities = ["Critical", "High", "Medium", "Low", "Info"]
    .map((sev) => ({ name: sev, value: sevCounts[sev] ?? 0, color: SEVERITY_COLORS[sev] }))
    .filter((item) => item.value > 0);

  const totalDisplayed = activeSeverities.reduce((acc, s) => acc + s.value, 0);
  const donutData =
    activeSeverities.length > 0
      ? activeSeverities
      : [{ name: "Clean (0 Issues)", value: 1, color: "#10B981" }];

  // 3. OWASP Matrix data
  const owaspMatrix = report.owasp_matrix ?? [];

  // 4. ML Feature Importance data
  const featureImportances = pred.feature_importances ?? [];

  return (
    <div className="space-y-5">
      {/* Row 1: Radial Health Gauge + Severity Distribution Donut */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {/* Health Gauge */}
        <div className="glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Security Health Gauge</h3>
              <p className="text-xs text-slate-400">
                Composite score derived from passive signals &amp; ML probabilities
              </p>
            </div>
            <span
              className="rounded-full px-2.5 py-0.5 text-[11px] font-bold"
              style={{
                backgroundColor: `${gaugeColor}22`,
                color: gaugeColor,
                border: `1px solid ${gaugeColor}55`,
              }}
            >
              {pred.risk_tier.toUpperCase()} RISK
            </span>
          </div>

          <div className="relative mt-2 h-[230px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={gaugeData}
                  cx="50%"
                  cy="74%"
                  startAngle={180}
                  endAngle={0}
                  innerRadius={76}
                  outerRadius={106}
                  paddingAngle={2}
                  dataKey="value"
                  stroke="none"
                >
                  <Cell fill={gaugeColor} />
                  <Cell fill="#1E293B" />
                </Pie>
              </PieChart>
            </ResponsiveContainer>
            <div className="pointer-events-none absolute inset-x-0 bottom-8 flex flex-col items-center">
              <span className="text-4xl font-extrabold text-white">
                {score}
                <span className="text-base font-semibold text-slate-500">/100</span>
              </span>
              <span className="mt-1 text-xs font-medium text-slate-400">
                Confidence: {(pred.confidence * 100).toFixed(1)}%
              </span>
            </div>
          </div>

          <div className="mt-1 flex justify-between border-t border-slate-800 pt-3 text-[11px] text-slate-400">
            <span className="text-rose-400">0–43 High Risk</span>
            <span className="text-amber-400">44–77 Medium Risk</span>
            <span className="text-emerald-400">78–100 Low Risk</span>
          </div>
        </div>

        {/* Severity Distribution Donut */}
        <div className="glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-white">Severity Distribution</h3>
              <p className="text-xs text-slate-400">
                {isPremium
                  ? "Full passive findings classified by CVSS-aligned severity"
                  : "Basic tier findings preview (upgrade for deep checks)"}
              </p>
            </div>
            <span className="rounded-lg border border-slate-700 bg-slate-800/80 px-2.5 py-1 font-mono text-[11px] text-slate-300">
              {totalDisplayed} shown
            </span>
          </div>

          <div className="relative mt-2 h-[250px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={donutData}
                  cx="50%"
                  cy="46%"
                  innerRadius={58}
                  outerRadius={88}
                  paddingAngle={activeSeverities.length > 1 ? 3 : 0}
                  dataKey="value"
                  stroke="#0B1120"
                  strokeWidth={2}
                >
                  {donutData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0F172A",
                    borderColor: "#334155",
                    borderRadius: "10px",
                    fontSize: "12px",
                    color: "#F8FAFC",
                  }}
                />
                <Legend
                  verticalAlign="bottom"
                  height={32}
                  iconType="circle"
                  wrapperStyle={{ fontSize: "12px", color: "#CBD5E1" }}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="pointer-events-none absolute inset-x-0 top-[35%] flex flex-col items-center">
              <span className="text-2xl font-extrabold text-white">{totalDisplayed}</span>
              <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                {totalDisplayed === 0 ? "Clean" : "Issues"}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Row 2: OWASP Top 10 Coverage Chart (Bar / Radar Toggle) */}
      <div className="glass-card rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-white">
              OWASP Top 10 (2021) Passive Coverage Map
            </h3>
            <p className="text-xs text-slate-400">
              Pass vs. Warning vs. Fail posture across A01–A10 (active-only controls honestly marked N/A)
            </p>
          </div>
          {isPremium && (
            <div className="inline-flex rounded-xl border border-slate-700/80 bg-[#070B14] p-1">
              <button
                onClick={() => setOwaspChartType("bar")}
                className={`rounded-lg px-3 py-1 text-xs font-semibold transition ${
                  owaspChartType === "bar"
                    ? "bg-indigo-600 text-white"
                    : "text-slate-400 hover:text-white"
                }`}
              >
                Bar View
              </button>
              <button
                onClick={() => setOwaspChartType("radar")}
                className={`rounded-lg px-3 py-1 text-xs font-semibold transition ${
                  owaspChartType === "radar"
                    ? "bg-indigo-600 text-white"
                    : "text-slate-400 hover:text-white"
                }`}
              >
                Radar View
              </button>
            </div>
          )}
        </div>

        {isPremium ? (
          <div className="mt-4 h-[330px] w-full">
            {owaspChartType === "bar" ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={owaspMatrix}
                  layout="vertical"
                  margin={{ top: 4, right: 24, left: 16, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" horizontal={false} />
                  <XAxis
                    type="number"
                    domain={[0, 100]}
                    ticks={[18, 55, 100]}
                    tickFormatter={(v) => (v === 100 ? "Pass" : v === 55 ? "Warn" : "Fail")}
                    stroke="#64748B"
                    fontSize={11}
                  />
                  <YAxis
                    type="category"
                    dataKey="short_name"
                    width={118}
                    stroke="#CBD5E1"
                    fontSize={11}
                  />
                  <Tooltip
                    cursor={{ fill: "rgba(99,102,241,0.08)" }}
                    content={({ active, payload }) => {
                      if (!active || !payload?.length) return null;
                      const d = payload[0].payload;
                      return (
                        <div className="max-w-xs rounded-xl border border-slate-700 bg-[#0F172A] p-3 text-xs shadow-xl">
                          <div className="font-bold text-white">
                            {d.id}: {d.name}
                          </div>
                          <div className="mt-1 flex items-center gap-2">
                            <span
                              className="rounded px-1.5 py-0.5 font-bold"
                              style={{
                                backgroundColor: `${STATUS_COLORS[d.status]}22`,
                                color: STATUS_COLORS[d.status],
                              }}
                            >
                              {d.status}
                            </span>
                            <span className="text-slate-300">{d.issue_count} finding(s)</span>
                          </div>
                          <p className="mt-1.5 text-[11px] text-slate-400">{d.scope_note}</p>
                        </div>
                      );
                    }}
                  />
                  <Bar dataKey="score" radius={[0, 6, 6, 0]} barSize={19}>
                    {owaspMatrix.map((entry, idx) => (
                      <Cell key={idx} fill={STATUS_COLORS[entry.status] || "#475569"} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <RadarChart cx="50%" cy="50%" outerRadius="74%" data={owaspMatrix}>
                  <PolarGrid stroke="rgba(148,163,184,0.2)" />
                  <PolarAngleAxis dataKey="short_name" tick={{ fill: "#CBD5E1", fontSize: 11 }} />
                  <PolarRadiusAxis
                    angle={30}
                    domain={[0, 100]}
                    tick={{ fill: "#64748B", fontSize: 10 }}
                  />
                  <Radar
                    name="OWASP Posture"
                    dataKey="score"
                    stroke="#22D3EE"
                    fill="#6366F1"
                    fillOpacity={0.32}
                    strokeWidth={2}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0F172A",
                      borderColor: "#334155",
                      borderRadius: "10px",
                      fontSize: "12px",
                    }}
                  />
                </RadarChart>
              </ResponsiveContainer>
            )}
          </div>
        ) : (
          <LockedUpsell
            title="Unlock Full OWASP Top 10 (A01–A10) Visual Posture Map"
            subtitle="Sign in with a Pro or Admin account to inspect interactive Bar & Radar OWASP coverage including cookie flags, wildcard CORS, server banners, and static code injection checks."
            previewLines={[
              "A01 Broken Access Control    ████████░░  Fail (Wildcard CORS)",
              "A02 Cryptographic Failures   █████░░░░░  Fail (HSTS / Secrets)",
              "A05 Security Misconfig       ██████░░░░  Fail (Server Banner / Cookies)",
            ]}
            onUpgradeClick={onUpgradeClick}
          />
        )}
      </div>

      {/* Row 3: Decision Tree Explainability (Premium) */}
      <div className="glass-card rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-500/20 text-indigo-300">
              <Brain className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-white">
                Decision Tree Explainability (Why the AI Made This Call)
              </h3>
              <p className="text-xs text-slate-400">
                scikit-learn DecisionTreeClassifier trained on {pred.dataset_size} labelled profiles &bull;
                Test Accuracy: {(pred.model_accuracy * 100).toFixed(1)}%
              </p>
            </div>
          </div>
        </div>

        {isPremium ? (
          <div className="mt-4 grid grid-cols-1 gap-5 lg:grid-cols-5">
            {/* Feature Importance Bar Chart */}
            <div className="h-[245px] lg:col-span-3">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={featureImportances}
                  layout="vertical"
                  margin={{ top: 4, right: 28, left: 8, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" horizontal={false} />
                  <XAxis
                    type="number"
                    domain={[0, 100]}
                    unit="%"
                    stroke="#64748B"
                    fontSize={11}
                  />
                  <YAxis
                    type="category"
                    dataKey="label"
                    width={120}
                    stroke="#E2E8F0"
                    fontSize={11}
                  />
                  <Tooltip
                    cursor={{ fill: "rgba(99,102,241,0.08)" }}
                    content={({ active, payload }) => {
                      if (!active || !payload?.length) return null;
                      const d = payload[0].payload;
                      return (
                        <div className="rounded-xl border border-slate-700 bg-[#0F172A] p-2.5 text-xs shadow-xl">
                          <div className="font-bold text-white">{d.label}</div>
                          <div className="mt-1 text-cyan-300">
                            Model Split Weight: <strong>{d.importance_pct}%</strong>
                          </div>
                          <div className="text-slate-300">
                            Observed Value: <strong>{d.observed}</strong>
                          </div>
                        </div>
                      );
                    }}
                  />
                  <Bar dataKey="importance_pct" radius={[0, 6, 6, 0]} barSize={20}>
                    {featureImportances.map((entry, idx) => (
                      <Cell
                        key={idx}
                        fill={
                          entry.importance_pct >= 25
                            ? "#22D3EE"
                            : entry.importance_pct >= 12
                            ? "#6366F1"
                            : "#818CF8"
                        }
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>

            {/* Decision Path Rules + Class Probabilities */}
            <div className="flex flex-col justify-between rounded-xl border border-slate-800 bg-[#070B14]/80 p-4 lg:col-span-2">
              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider text-cyan-300">
                  Decision Path Fired
                </h4>
                <div className="mt-2.5 space-y-1.5">
                  {pred.decision_rules.map((rule, idx) => (
                    <div
                      key={idx}
                      className="rounded-lg border border-slate-800 bg-slate-900/80 px-2.5 py-1.5 font-mono text-[11px] text-slate-200"
                    >
                      <span className="mr-1.5 font-bold text-indigo-400">#{idx + 1}</span>
                      {rule}
                    </div>
                  ))}
                </div>
              </div>

              <div className="mt-4 space-y-2 border-t border-slate-800 pt-3">
                <h4 className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
                  Class Probabilities
                </h4>
                {(["Low", "Medium", "High"] as const).map((cls) => {
                  const pct = Math.round((pred.class_probabilities[cls] ?? 0) * 100);
                  const barCol =
                    cls === "Low"
                      ? "bg-emerald-500"
                      : cls === "Medium"
                      ? "bg-amber-500"
                      : "bg-rose-500";
                  return (
                    <div key={cls}>
                      <div className="flex justify-between text-[11px]">
                        <span className="font-semibold text-slate-300">{cls} Risk</span>
                        <span className="font-mono text-slate-400">{pct}%</span>
                      </div>
                      <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                        <div className={`h-full rounded-full ${barCol}`} style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        ) : (
          <LockedUpsell
            title="Unlock Decision Tree Feature Importance & Split Rules"
            subtitle="Inspect the exact ML feature weights, decision tree path conditions, and class probability breakdown that produced this security rating."
            previewLines={[
              "Feature Weights: Exposed Secrets (44.1%) | Missing Headers (24.5%) | OWASP Findings (18.9%)",
              "Rule #1: Exposed Secrets > 0.5  -->  Branch: HIGH RISK (Confidence 97.2%)",
            ]}
            onUpgradeClick={onUpgradeClick}
          />
        )}
      </div>
    </div>
  );
}

function LockedUpsell({
  title,
  subtitle,
  previewLines,
  onUpgradeClick,
}: {
  title: string;
  subtitle: string;
  previewLines: string[];
  onUpgradeClick: () => void;
}) {
  return (
    <div className="mt-4 rounded-xl border border-dashed border-indigo-500/45 bg-gradient-to-br from-indigo-950/40 via-slate-900/90 to-slate-950 p-5 text-center">
      <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-full bg-indigo-500/20 text-indigo-300">
        <Lock className="h-5 w-5" />
      </div>
      <h4 className="mt-2.5 text-sm font-bold text-white">{title}</h4>
      <p className="mx-auto mt-1 max-w-xl text-xs text-slate-400">{subtitle}</p>
      <div className="mx-auto mt-3 max-w-lg select-none rounded-lg border border-slate-800 bg-[#070B14]/80 p-3 text-left font-mono text-[11px] text-slate-400 blur-[4px]">
        {previewLines.map((line, i) => (
          <div key={i}>{line}</div>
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
  );
}
