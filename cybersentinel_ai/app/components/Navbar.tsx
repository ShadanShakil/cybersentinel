"use client";

import React, { useState } from "react";
import {
  ChevronDown,
  ChevronUp,
  Crown,
  KeyRound,
  LogIn,
  LogOut,
  ShieldCheck,
  Sparkles,
  User,
  X,
  Zap,
} from "lucide-react";
import type { AccessTier, DemoCredential, UserProfile } from "../types";

interface NavbarProps {
  tier: AccessTier;
  user: UserProfile | null;
  demoCredentials: DemoCredential[];
  loginOpen: boolean;
  onOpenLogin: () => void;
  onCloseLogin: () => void;
  onLogin: (email: string, password: string) => Promise<{ ok: boolean; error?: string }>;
  onLogout: () => Promise<void>;
}

export default function Navbar({
  tier,
  user,
  demoCredentials,
  loginOpen,
  onOpenLogin,
  onCloseLogin,
  onLogin,
  onLogout,
}: NavbarProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [showCreds, setShowCreds] = useState(false);

  const badgeStyle =
    tier === "Admin"
      ? "bg-cyan-500/15 text-cyan-300 border-cyan-500/40"
      : tier === "Premium"
      ? "bg-indigo-500/20 text-indigo-300 border-indigo-500/45"
      : "bg-slate-700/40 text-slate-300 border-slate-600/50";

  const badgeText =
    tier === "Admin" ? "ADMIN ACCESS" : tier === "Premium" ? "PRO AUDITOR" : "FREE DEMO";

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setErrorMsg(null);
    const res = await onLogin(email, password);
    setSubmitting(false);
    if (!res.ok) {
      setErrorMsg(res.error || "Sign in failed.");
    } else {
      setEmail("");
      setPassword("");
    }
  }

  async function handleQuickLogin(demoEmail: string, demoPassword: string) {
    setSubmitting(true);
    setErrorMsg(null);
    const res = await onLogin(demoEmail, demoPassword);
    setSubmitting(false);
    if (!res.ok) {
      setErrorMsg(res.error || "Quick sign-in failed.");
    }
  }

  return (
    <>
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#070B14]/85 backdrop-blur-xl">
        <div className="mx-auto flex max-w-[1440px] items-center justify-between gap-4 px-4 py-3.5 sm:px-6 lg:px-8">
          {/* Brand */}
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-500 via-indigo-600 to-cyan-500 shadow-lg shadow-indigo-500/25">
              <ShieldCheck className="h-5 w-5 text-white" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="bg-gradient-to-r from-white via-sky-200 to-indigo-300 bg-clip-text text-lg font-extrabold tracking-tight text-transparent sm:text-xl">
                  CyberSentinel AI
                </h1>
                <span className="hidden rounded-md border border-indigo-500/30 bg-indigo-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-300 sm:inline-block">
                  v2.0 REACT AGENT
                </span>
              </div>
              <p className="hidden text-xs text-slate-400 sm:block">
                Autonomous Digital Security &amp; Privacy Auditor &bull; OWASP Top 10 &bull; Explainable ML
              </p>
            </div>
          </div>

          {/* Right Controls */}
          <div className="flex items-center gap-3">
            <div className="hidden flex-col items-end md:flex">
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-bold tracking-wider ${badgeStyle}`}
              >
                {tier === "Admin" ? (
                  <Crown className="h-3 w-3" />
                ) : tier === "Premium" ? (
                  <Sparkles className="h-3 w-3" />
                ) : (
                  <User className="h-3 w-3" />
                )}
                {badgeText}
              </span>
              <span className="mt-0.5 text-[11px] text-slate-400">
                {user ? `${user.name} (${user.email})` : "Guest Session • No Login Required"}
              </span>
            </div>

            {user ? (
              <button
                onClick={onLogout}
                className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-800/80 px-3.5 py-2 text-xs font-semibold text-slate-200 transition hover:border-slate-600 hover:bg-slate-800"
              >
                <LogOut className="h-3.5 w-3.5 text-slate-400" />
                <span>Sign Out</span>
              </button>
            ) : (
              <button
                onClick={onOpenLogin}
                className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-indigo-600 to-cyan-600 px-4 py-2 text-xs font-bold text-white shadow-lg shadow-indigo-500/25 transition hover:from-indigo-500 hover:to-cyan-500"
              >
                <LogIn className="h-3.5 w-3.5" />
                <span>Pro / Admin Login</span>
              </button>
            )}
          </div>
        </div>
      </header>

      {/* Sign-In Modal */}
      {loginOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm">
          <div className="relative w-full max-w-md rounded-2xl border border-slate-700/80 bg-[#0F172A] p-6 shadow-2xl shadow-black/60">
            <button
              onClick={onCloseLogin}
              aria-label="Close login modal"
              className="absolute right-4 top-4 rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-800 hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>

            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/20 text-indigo-400">
                <KeyRound className="h-5 w-5" />
              </div>
              <div>
                <h2 className="text-lg font-bold text-white">Sign In to CyberSentinel AI</h2>
                <p className="text-xs text-slate-400">
                  Unlock full OWASP Top 10, Redacted Evidence, AI Explainability &amp; Admin Controls
                </p>
              </div>
            </div>

            <form onSubmit={handleSubmit} className="mt-5 space-y-3.5">
              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-300">
                  Work Email
                </label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="pro@cybersentinel.ai"
                  className="w-full rounded-xl border border-slate-700 bg-[#070B14] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-300">
                  Password
                </label>
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full rounded-xl border border-slate-700 bg-[#070B14] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                />
              </div>

              {errorMsg && (
                <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                  {errorMsg}
                </div>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="w-full rounded-xl bg-gradient-to-r from-indigo-600 to-cyan-600 py-2.5 text-sm font-bold text-white shadow-lg shadow-indigo-500/25 transition hover:from-indigo-500 hover:to-cyan-500 disabled:opacity-60"
              >
                {submitting ? "Authenticating..." : "Sign In"}
              </button>
            </form>

            {/* Subtle Evaluator Demo Credentials Drawer */}
            <div className="mt-5 rounded-xl border border-slate-800 bg-[#070B14]/80">
              <button
                type="button"
                onClick={() => setShowCreds((prev) => !prev)}
                className="flex w-full items-center justify-between px-3.5 py-2.5 text-left text-xs font-semibold text-slate-300 hover:text-white"
              >
                <span className="inline-flex items-center gap-2">
                  <Zap className="h-3.5 w-3.5 text-cyan-400" />
                  Demo Credentials (Evaluator Quick-Access)
                </span>
                {showCreds ? (
                  <ChevronUp className="h-4 w-4 text-slate-400" />
                ) : (
                  <ChevronDown className="h-4 w-4 text-slate-400" />
                )}
              </button>

              {showCreds && (
                <div className="border-t border-slate-800 px-3.5 py-3">
                  <div className="space-y-2">
                    {demoCredentials.map((cred) => (
                      <div
                        key={cred.email}
                        className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-900/70 px-2.5 py-2 text-[11px]"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate font-mono font-semibold text-slate-200">
                              {cred.email}
                            </span>
                            <span
                              className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                                cred.role === "Admin"
                                  ? "bg-cyan-500/20 text-cyan-300"
                                  : cred.tier === "Premium"
                                  ? "bg-indigo-500/20 text-indigo-300"
                                  : "bg-slate-700 text-slate-300"
                              }`}
                            >
                              {cred.role === "Admin" ? "ADMIN" : cred.tier.toUpperCase()}
                            </span>
                          </div>
                          <div className="mt-0.5 font-mono text-slate-400">
                            Pass: {cred.password}
                          </div>
                        </div>
                        <button
                          type="button"
                          disabled={submitting}
                          onClick={() => handleQuickLogin(cred.email, cred.password)}
                          className="shrink-0 rounded-lg border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-1 text-[11px] font-semibold text-indigo-200 transition hover:bg-indigo-500/30"
                        >
                          Use
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </>
  );
}
