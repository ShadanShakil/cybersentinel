"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  AlertOctagon,
  BarChart3,
  Bot,
  Crown,
  Download,
  FileCode2,
  FileText,
  Globe,
  History,
  Loader2,
  Lock,
  Play,
  Shield,
  Sparkles,
  Upload,
  X,
  Zap,
} from "lucide-react";

import AdminPanel from "./components/AdminPanel";
import ChartsPanel from "./components/ChartsPanel";
import FindingsTable from "./components/FindingsTable";
import KpiCards from "./components/KpiCards";
import Navbar from "./components/Navbar";
import ReasoningTrace from "./components/ReasoningTrace";
import type {
  AccessTier,
  AuditReport,
  DemoCredential,
  DemoScenario,
  HistoryItem,
  UserProfile,
} from "./types";

type ActiveTab = "overview" | "findings" | "trace" | "admin";

interface LastScanParams {
  target_url?: string;
  file_name?: string;
  file_content?: string;
  demo_scenario_id?: string;
}

const FALLBACK_DEMOS: DemoScenario[] = [
  {
    id: "enterprise_secure",
    label: "Well-Secured Enterprise Site",
    short_label: "1. Enterprise Site",
    badge: "LOW RISK",
    mode: "url",
    target_display: "https://portal.aegis-enterprise.io",
    description: "Hardened FinTech portal with HTTPS, HSTS, strict CSP, and hardened cookies.",
  },
  {
    id: "startup_misconfigured",
    label: "Misconfigured Startup Web App",
    short_label: "2. Startup Web App",
    badge: "HIGH RISK",
    mode: "url",
    target_display: "http://api.fastlaunch-startup.io",
    description: "Plaintext HTTP endpoint with wildcard CORS, exposed Apache/PHP banners & weak cookies.",
  },
  {
    id: "leaky_env",
    label: "Leaky .env Configuration File",
    short_label: "3. Leaky .env File",
    badge: "CRITICAL SECRETS",
    mode: "file",
    target_display: "production.env",
    description: "Committed .env exposing synthetic AWS/OpenAI keys, DB URI password & DEBUG=true.",
  },
  {
    id: "pii_app_log",
    label: "Application Log with Exposed PII",
    short_label: "4. PII & Log Leak",
    badge: "PII & LOG LEAK",
    mode: "file",
    target_display: "customer_kyc_service.log",
    description: "KYC service log leaking emails, National IDs (CNIC/SSN), phone numbers & JWT.",
  },
  {
    id: "invalid_unreachable",
    label: "Invalid / Unreachable Input",
    short_label: "5. Error Handling",
    badge: "ERROR HANDLING",
    mode: "url",
    target_display: "https://unreachable-node.invalid-demo.local",
    description: "Demonstrates resilient ReAct error handling with zero crashes.",
  },
];

export default function CyberSentinelDashboard() {
  // Auth & Tier State
  const [tier, setTier] = useState<AccessTier>("Free");
  const [user, setUser] = useState<UserProfile | null>(null);
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [loginOpen, setLoginOpen] = useState(false);
  const [demoCredentials, setDemoCredentials] = useState<DemoCredential[]>([]);

  // Audit Inputs & Results
  const [demos, setDemos] = useState<DemoScenario[]>(FALLBACK_DEMOS);
  const [targetUrl, setTargetUrl] = useState("");
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [uploadedFileContent, setUploadedFileContent] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [report, setReport] = useState<AuditReport | null>(null);
  const [lastScanParams, setLastScanParams] = useState<LastScanParams | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [activeTab, setActiveTab] = useState<ActiveTab>("overview");
  const [toast, setToast] = useState<string | null>(null);

  const isPremium = tier === "Premium" || tier === "Admin";
  const isAdmin = tier === "Admin";

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 3200);
  }, []);

  // Load initial session, demo scenarios, and demo credentials on mount
  useEffect(() => {
    const savedToken =
      typeof window !== "undefined" ? sessionStorage.getItem("cs_token") : null;
    if (savedToken) setAuthToken(savedToken);

    const headers: Record<string, string> = {};
    if (savedToken) headers["Authorization"] = `Bearer ${savedToken}`;

    Promise.all([
      fetch("/api/auth/me", { headers, credentials: "include" }).then((r) =>
        r.ok ? r.json() : null
      ),
      fetch("/api/demos").then((r) => (r.ok ? r.json() : null)),
      fetch("/api/auth/demo-credentials").then((r) => (r.ok ? r.json() : null)),
    ])
      .then(([meData, demoData, credData]) => {
        if (meData) {
          setTier(meData.tier || "Free");
          setUser(meData.user || null);
        }
        if (demoData?.scenarios?.length) setDemos(demoData.scenarios);
        if (credData?.accounts?.length) setDemoCredentials(credData.accounts);
      })
      .catch(() => {
        // Keep clean fallback defaults if backend is starting up
      });
  }, []);

  // Core Audit Runner
  const runAudit = useCallback(
    async (
      params: LastScanParams,
      options?: { tokenOverride?: string | null; recordHistory?: boolean }
    ) => {
      setScanning(true);
      try {
        const tokenToUse =
          options?.tokenOverride !== undefined ? options.tokenOverride : authToken;
        const headers: Record<string, string> = { "Content-Type": "application/json" };
        if (tokenToUse) headers["Authorization"] = `Bearer ${tokenToUse}`;

        const res = await fetch("/api/audit", {
          method: "POST",
          headers,
          credentials: "include",
          body: JSON.stringify(params),
        });
        const data: AuditReport = await res.json();
        setReport(data);
        setLastScanParams(params);

        if (!data.success) {
          setActiveTab("trace");
        } else if (activeTab === "admin" && !isAdmin) {
          setActiveTab("overview");
        }

        if (options?.recordHistory !== false) {
          const entry: HistoryItem = {
            id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            timestamp: data.timestamp,
            target: data.target_display,
            mode: data.scan_type.toUpperCase(),
            tier: data.tier,
            riskTier: data.prediction?.risk_tier ?? "Error",
            healthScore: data.prediction ? `${data.prediction.health_score}/100` : "N/A",
            findings: data.total_findings_count ?? 0,
            elapsedMs: data.elapsed_ms,
            report: data,
          };
          setHistory((prev) => [entry, ...prev].slice(0, 20));
        }
      } catch {
        setReport({
          success: false,
          error:
            "Unable to reach the CyberSentinel FastAPI backend (/api/audit). Ensure the API server is running.",
          target_display: params.target_url || params.file_name || "Audit Target",
          scan_type: "none",
          tier,
          is_premium: isPremium,
          timestamp: new Date().toLocaleString(),
          elapsed_ms: 0,
          reasoning_trace: [
            {
              stage: "Perception",
              timestamp_ms: 0,
              thought: "Attempting to dispatch audit request to /api/audit.",
              action: "POST /api/audit",
              observation: "Network connection to backend API failed.",
              status: "error",
            },
          ],
        });
      } finally {
        setScanning(false);
      }
    },
    [authToken, activeTab, isAdmin, isPremium, tier]
  );

  // Auth Handlers (auto-refresh active audit when tier changes!)
  async function handleLogin(
    email: string,
    password: string
  ): Promise<{ ok: boolean; error?: string }> {
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ email, password }),
      });
      const data = await res.json();
      if (!res.ok) {
        return { ok: false, error: data.detail || "Invalid credentials." };
      }
      setAuthToken(data.token);
      sessionStorage.setItem("cs_token", data.token);
      setUser(data.user);
      setTier(data.tier);
      setLoginOpen(false);
      showToast(data.message || "Signed in successfully.");

      if (lastScanParams) {
        await runAudit(lastScanParams, { tokenOverride: data.token, recordHistory: false });
      }
      return { ok: true };
    } catch {
      return { ok: false, error: "Unable to connect to authentication API." };
    }
  }

  async function handleLogout() {
    await fetch("/api/auth/logout", { method: "POST", credentials: "include" }).catch(() => {});
    setAuthToken(null);
    sessionStorage.removeItem("cs_token");
    setUser(null);
    setTier("Free");
    if (activeTab === "admin") setActiveTab("overview");
    showToast("Signed out. Switched back to Free Demo tier.");
    if (lastScanParams) {
      await runAudit(lastScanParams, { tokenOverride: null, recordHistory: false });
    }
  }

  // File Upload Reader
  function handleFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      setUploadedFileName(file.name);
      setUploadedFileContent(String(reader.result || ""));
    };
    reader.readAsText(file);
  }

  // Report Exporter (HTML / Markdown / CSV)
  async function handleExport(format: "html" | "markdown" | "csv") {
    if (!report || !report.success) return;
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (authToken) headers["Authorization"] = `Bearer ${authToken}`;

    try {
      const res = await fetch("/api/report/export", {
        method: "POST",
        headers,
        credentials: "include",
        body: JSON.stringify({ format, report }),
      });
      if (!res.ok) {
        showToast("Pro or Admin access required to export reports.");
        return;
      }
      const text = await res.text();
      const ext = format === "markdown" ? "md" : format;
      const mime =
        format === "html"
          ? "text/html"
          : format === "csv"
          ? "text/csv"
          : "text/markdown";
      const blob = new Blob([text], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      const slug = report.target_display.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 36);
      a.href = url;
      a.download = `cybersentinel_${slug}.${ext}`;
      a.click();
      URL.revokeObjectURL(url);
      showToast(`Exported ${ext.toUpperCase()} executive report.`);
    } catch {
      showToast("Failed to export report.");
    }
  }

  function handleCustomAuditSubmit(e: React.FormEvent) {
    e.preventDefault();
    runAudit({
      target_url: targetUrl.trim() || undefined,
      file_name: uploadedFileName || undefined,
      file_content: uploadedFileContent || undefined,
    });
  }

  return (
    <div className="flex min-h-screen flex-col">
      <Navbar
        tier={tier}
        user={user}
        demoCredentials={demoCredentials}
        loginOpen={loginOpen}
        onOpenLogin={() => setLoginOpen(true)}
        onCloseLogin={() => setLoginOpen(false)}
        onLogin={handleLogin}
        onLogout={handleLogout}
      />

      {/* Toast Notification */}
      {toast && (
        <div className="fixed bottom-5 right-5 z-50 rounded-xl border border-indigo-500/40 bg-[#0F172A] px-4 py-2.5 text-xs font-semibold text-indigo-100 shadow-2xl shadow-black/60">
          {toast}
        </div>
      )}

      {/* Main Two-Column Executive Layout */}
      <main className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col gap-6 px-4 py-6 sm:px-6 lg:flex-row lg:px-8">
        {/* LEFT RAIL: Audit Command Center & 5 Demo Scenarios */}
        <aside className="w-full shrink-0 space-y-5 lg:w-[320px]">
          {/* Target Input Card */}
          <form onSubmit={handleCustomAuditSubmit} className="glass-card rounded-2xl p-5">
            <div className="flex items-center gap-2 text-xs font-extrabold uppercase tracking-wider text-cyan-300">
              <Shield className="h-4 w-4" />
              Audit Target Sensors
            </div>

            <div className="mt-4 space-y-3.5">
              <div>
                <label className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                  <Globe className="h-3.5 w-3.5 text-slate-400" />
                  Website URL (Passive HTTP Check)
                </label>
                <input
                  type="text"
                  value={targetUrl}
                  onChange={(e) => setTargetUrl(e.target.value)}
                  placeholder="https://example.com"
                  className="w-full rounded-xl border border-slate-700 bg-[#070B14] px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                />
              </div>

              <div>
                <label className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-slate-300">
                  <FileCode2 className="h-3.5 w-3.5 text-slate-400" />
                  Config, Code, or Log File
                </label>
                <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-slate-700 bg-[#070B14]/75 px-3 py-4 text-center transition hover:border-indigo-500/60 hover:bg-slate-900/60">
                  <Upload className="h-4 w-4 text-indigo-400" />
                  <span className="mt-1.5 text-xs font-semibold text-slate-300">
                    {uploadedFileName ? uploadedFileName : "Click to upload file"}
                  </span>
                  <span className="mt-0.5 text-[10px] text-slate-500">
                    .env, .py, .js, .txt, .log, .json, .yaml
                  </span>
                  <input
                    type="file"
                    accept=".env,.py,.js,.ts,.txt,.log,.json,.yaml,.yml"
                    onChange={handleFileChange}
                    className="hidden"
                  />
                </label>
                {uploadedFileName && (
                  <button
                    type="button"
                    onClick={() => {
                      setUploadedFileName(null);
                      setUploadedFileContent(null);
                    }}
                    className="mt-1.5 inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-rose-300"
                  >
                    <X className="h-3 w-3" /> Clear uploaded file
                  </button>
                )}
              </div>

              <button
                type="submit"
                disabled={scanning}
                className="flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-indigo-600 to-cyan-600 py-2.5 text-xs font-bold text-white shadow-lg shadow-indigo-500/25 transition hover:from-indigo-500 hover:to-cyan-500 disabled:opacity-60"
              >
                {scanning ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" /> Running ReAct Agent...
                  </>
                ) : (
                  <>
                    <Play className="h-3.5 w-3.5" /> Run Security Audit
                  </>
                )}
              </button>
            </div>
          </form>

          {/* 5 One-Click Offline Demo Scenarios */}
          <div className="glass-card rounded-2xl p-5">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-1.5 text-xs font-extrabold uppercase tracking-wider text-indigo-300">
                <Zap className="h-4 w-4 text-cyan-400" />
                5 Instant Demo Scenarios
              </span>
              <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-semibold text-slate-400">
                OFFLINE
              </span>
            </div>
            <p className="mt-1 text-[11px] text-slate-400">
              One-click presets for live evaluation without internet dependency:
            </p>

            <div className="mt-3 space-y-2">
              {demos.map((sc) => {
                const badgeCol = sc.badge.includes("LOW")
                  ? "text-emerald-300 bg-emerald-500/15 border-emerald-500/35"
                  : sc.badge.includes("HIGH") || sc.badge.includes("CRITICAL")
                  ? "text-rose-300 bg-rose-500/15 border-rose-500/35"
                  : sc.badge.includes("PII")
                  ? "text-amber-300 bg-amber-500/15 border-amber-500/35"
                  : "text-slate-300 bg-slate-700/40 border-slate-600/40";

                return (
                  <button
                    key={sc.id}
                    disabled={scanning}
                    onClick={() => runAudit({ demo_scenario_id: sc.id })}
                    className="group w-full rounded-xl border border-slate-800 bg-[#070B14]/85 p-3 text-left transition hover:border-indigo-500/50 hover:bg-slate-900/90 disabled:opacity-60"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-bold text-slate-100 group-hover:text-white">
                        {sc.short_label}
                      </span>
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[9px] font-extrabold ${badgeCol}`}
                      >
                        {sc.badge}
                      </span>
                    </div>
                    <p className="mt-1 line-clamp-2 text-[11px] text-slate-400">
                      {sc.description}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          <p className="px-2 text-[11px] leading-relaxed text-slate-500">
            Ethical Scope: Strictly passive, read-only inspection mapped to OWASP Top 10 (2021).
            No active exploitation or port scanning.
          </p>
        </aside>

        {/* RIGHT CANVAS: Executive Dashboard */}
        <section className="min-w-0 flex-1 space-y-5">
          {/* Navigation Tabs (Always accessible when Admin or after an audit runs) */}
          {(report || isAdmin) && (
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-3">
              <div className="flex flex-wrap gap-2">
                {report?.success && (
                  <>
                    <TabButton
                      active={activeTab === "overview"}
                      onClick={() => setActiveTab("overview")}
                      icon={<BarChart3 className="h-3.5 w-3.5" />}
                      label="Overview & Charts"
                    />
                    <TabButton
                      active={activeTab === "findings"}
                      onClick={() => setActiveTab("findings")}
                      icon={<FileText className="h-3.5 w-3.5" />}
                      label={`Findings & Playbook (${report.total_findings_count ?? 0})`}
                    />
                  </>
                )}
                {report && (
                  <TabButton
                    active={activeTab === "trace"}
                    onClick={() => setActiveTab("trace")}
                    icon={<Bot className="h-3.5 w-3.5" />}
                    label="Agent Reasoning Trace"
                  />
                )}
                {isAdmin && (
                  <TabButton
                    active={activeTab === "admin"}
                    onClick={() => setActiveTab("admin")}
                    icon={<Crown className="h-3.5 w-3.5 text-cyan-300" />}
                    label="Admin: Manage Access"
                  />
                )}
              </div>

              {/* Export Buttons (Pro/Admin) */}
              {report?.success && isPremium && (
                <div className="flex items-center gap-1.5">
                  {(["html", "markdown", "csv"] as const).map((fmt) => (
                    <button
                      key={fmt}
                      onClick={() => handleExport(fmt)}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-[11px] font-semibold text-slate-200 transition hover:border-indigo-500/50 hover:text-white"
                    >
                      <Download className="h-3 w-3 text-cyan-400" />
                      {fmt === "markdown" ? "MD" : fmt.toUpperCase()}
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Admin Console View when selected */}
          {activeTab === "admin" && isAdmin ? (
            <AdminPanel authToken={authToken} />
          ) : !report ? (
            /* Welcome Launchpad State */
            <div className="space-y-5">
              <div className="glass-card rounded-2xl border-indigo-500/25 p-7 shadow-glow">
                <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/35 bg-cyan-500/10 px-3 py-1 text-[11px] font-bold text-cyan-300">
                  <Sparkles className="h-3.5 w-3.5" />
                  STATE-DRIVEN REACT AI AGENT &bull; PASSIVE OWASP TOP 10
                </span>
                <h2 className="mt-3 text-2xl font-extrabold tracking-tight text-white sm:text-3xl">
                  Autonomous Security &amp; Privacy Auditing in Under 10 Seconds
                </h2>
                <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-300">
                  Inspect any website URL or uploaded config/log artifact—or launch one of the{" "}
                  <strong>5 Instant Demo Scenarios</strong> on the left to watch our ReAct agent
                  extract security features, run our explainable scikit-learn Decision Tree, and
                  generate prioritized OWASP Top 10 fixes.
                </p>

                {/* PEAS Architecture Cards */}
                <div className="mt-6 grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
                  {[
                    {
                      title: "1. Sensors",
                      desc: "Passive HTTP headers, TLS/cookie flags, & uploaded .env / code / log files",
                    },
                    {
                      title: "2. ReAct Reasoning",
                      desc: "Explicit Perception → Reasoning → Action telemetry logged live",
                    },
                    {
                      title: "3. ML Risk Model",
                      desc: "Trained Decision Tree predicting Risk Tier, 0–100 Score & split rules",
                    },
                    {
                      title: "4. OWASP Playbook",
                      desc: "A01–A10 posture mapping with redacted evidence & copy-paste fixes",
                    },
                  ].map((item) => (
                    <div
                      key={item.title}
                      className="rounded-xl border border-slate-800 bg-[#070B14]/80 p-4"
                    >
                      <div className="text-xs font-extrabold text-cyan-300">{item.title}</div>
                      <p className="mt-1 text-xs leading-relaxed text-slate-400">{item.desc}</p>
                    </div>
                  ))}
                </div>
              </div>

              {/* Quick Launch Scenario Grid */}
              <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2 xl:grid-cols-3">
                {demos.map((sc) => (
                  <button
                    key={sc.id}
                    disabled={scanning}
                    onClick={() => runAudit({ demo_scenario_id: sc.id })}
                    className="glass-card flex flex-col justify-between rounded-2xl p-5 text-left transition hover:-translate-y-0.5 hover:border-indigo-500/45"
                  >
                    <div>
                      <span className="rounded-full border border-indigo-500/35 bg-indigo-500/15 px-2.5 py-0.5 text-[10px] font-extrabold text-indigo-300">
                        {sc.badge}
                      </span>
                      <h3 className="mt-2.5 text-sm font-bold text-white">{sc.label}</h3>
                      <p className="mt-1 text-xs leading-relaxed text-slate-400">
                        {sc.description}
                      </p>
                    </div>
                    <div className="mt-4 flex items-center justify-between text-xs font-semibold text-cyan-300">
                      <span className="truncate font-mono text-[11px] text-slate-500">
                        {sc.target_display}
                      </span>
                      <span className="shrink-0">Launch →</span>
                    </div>
                  </button>
                ))}
              </div>
            </div>
          ) : !report.success ? (
            /* Graceful Error State (Scenario 5 / Invalid Host) */
            <div className="space-y-5">
              <div className="rounded-2xl border border-rose-500/45 bg-rose-950/25 p-5">
                <div className="flex items-start gap-3">
                  <AlertOctagon className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
                  <div>
                    <h3 className="text-sm font-bold text-rose-200">
                      Audit Halted Gracefully for{" "}
                      <code className="rounded bg-rose-950 px-1.5 py-0.5 font-mono text-xs">
                        {report.target_display}
                      </code>
                    </h3>
                    <p className="mt-1 text-xs leading-relaxed text-rose-200/80">
                      {report.error}
                    </p>
                    <p className="mt-2 text-[11px] text-slate-400">
                      Contained safely in {report.elapsed_ms.toFixed(1)} ms without crashing. Inspect
                      the ReAct trace below to verify agent fault handling.
                    </p>
                  </div>
                </div>
              </div>
              <ReasoningTrace
                report={report}
                isPremium={isPremium}
                onUpgradeClick={() => setLoginOpen(true)}
              />
            </div>
          ) : (
            /* Successful Active Audit Dashboard */
            <div className="space-y-5">
              {/* Target Banner */}
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800/80 bg-[#0F172A]/70 px-4 py-2.5 text-xs text-slate-400">
                <div className="flex flex-wrap items-center gap-2">
                  <span>Active Target:</span>
                  <code className="rounded bg-[#070B14] px-2 py-0.5 font-mono text-cyan-300">
                    {report.target_display}
                  </code>
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-bold uppercase text-slate-300">
                    {report.scan_type}
                  </span>
                  {report.demo_scenario && (
                    <span className="text-[11px] text-indigo-300">
                      &bull; Preset: {report.demo_scenario}
                    </span>
                  )}
                </div>
                <span className="font-mono text-[11px] text-slate-500">{report.timestamp}</span>
              </div>

              {/* Top KPI Cards */}
              <KpiCards report={report} />

              {/* Active Tab Body */}
              {activeTab === "overview" && (
                <>
                  <ChartsPanel
                    report={report}
                    isPremium={isPremium}
                    onUpgradeClick={() => setLoginOpen(true)}
                  />

                  {/* Session Audit History Table */}
                  <div className="glass-card rounded-2xl p-5">
                    <div className="flex items-center justify-between">
                      <h3 className="flex items-center gap-2 text-sm font-bold text-white">
                        <History className="h-4 w-4 text-indigo-400" />
                        Session Audit History
                      </h3>
                      {!isPremium && (
                        <span className="inline-flex items-center gap-1 text-[11px] text-slate-400">
                          <Lock className="h-3 w-3" /> Pro Feature
                        </span>
                      )}
                    </div>

                    {isPremium ? (
                      history.length === 0 ? (
                        <p className="mt-3 text-xs text-slate-400">
                          Run audits to build your session history log.
                        </p>
                      ) : (
                        <div className="mt-3 overflow-x-auto">
                          <table className="w-full text-left text-xs">
                            <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
                              <tr>
                                <th className="py-2 pr-3">Time</th>
                                <th className="py-2 pr-3">Target</th>
                                <th className="py-2 pr-3">Mode</th>
                                <th className="py-2 pr-3">Risk</th>
                                <th className="py-2 pr-3">Score</th>
                                <th className="py-2 pr-3">Findings</th>
                                <th className="py-2 text-right">Action</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/60">
                              {history.map((item) => (
                                <tr key={item.id} className="hover:bg-slate-900/40">
                                  <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">
                                    {item.timestamp.split(" ")[1] || item.timestamp}
                                  </td>
                                  <td className="max-w-[200px] truncate py-2.5 pr-3 font-mono text-slate-200">
                                    {item.target}
                                  </td>
                                  <td className="py-2.5 pr-3 text-slate-400">{item.mode}</td>
                                  <td className="py-2.5 pr-3 font-bold text-slate-200">
                                    {item.riskTier}
                                  </td>
                                  <td className="py-2.5 pr-3 font-mono text-cyan-300">
                                    {item.healthScore}
                                  </td>
                                  <td className="py-2.5 pr-3 text-slate-300">{item.findings}</td>
                                  <td className="py-2.5 text-right">
                                    <button
                                      onClick={() => setReport(item.report)}
                                      className="text-[11px] font-semibold text-indigo-400 hover:text-indigo-300"
                                    >
                                      View
                                    </button>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )
                    ) : (
                      <div className="mt-3 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-dashed border-indigo-500/40 bg-indigo-950/20 px-4 py-3 text-xs">
                        <span className="text-slate-300">
                          Unlock Executive HTML/MD/CSV Report Exports &amp; clickable Session Audit History with Pro Access.
                        </span>
                        <button
                          onClick={() => setLoginOpen(true)}
                          className="rounded-lg bg-indigo-600 px-3 py-1.5 font-bold text-white hover:bg-indigo-500"
                        >
                          Sign In
                        </button>
                      </div>
                    )}
                  </div>
                </>
              )}

              {activeTab === "findings" && (
                <FindingsTable
                  report={report}
                  isPremium={isPremium}
                  onUpgradeClick={() => setLoginOpen(true)}
                />
              )}

              {activeTab === "trace" && (
                <ReasoningTrace
                  report={report}
                  isPremium={isPremium}
                  onUpgradeClick={() => setLoginOpen(true)}
                />
              )}
            </div>
          )}
        </section>
      </main>
    </div>
  );
}

function TabButton({
  active,
  onClick,
  icon,
  label,
}: {
  active: boolean;
  onClick: () => void;
  icon: React.ReactNode;
  label: string;
}) {
  return (
    <button
      onClick={onClick}
      className={`inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-bold transition ${
        active
          ? "bg-indigo-600/20 text-white ring-1 ring-indigo-500/50"
          : "text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
      }`}
    >
      {icon}
      {label}
    </button>
  );
}
