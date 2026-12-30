"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  Crown,
  PlusCircle,
  RefreshCw,
  ShieldCheck,
  Trash2,
  UserCheck,
  UserMinus,
  Users,
} from "lucide-react";
import type { UserProfile } from "../types";

interface AdminPanelProps {
  authToken: string | null;
}

export default function AdminPanel({ authToken }: AdminPanelProps) {
  const [users, setUsers] = useState<UserProfile[]>([]);
  const [loading, setLoading] = useState(true);
  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  // Add User Form state
  const [newEmail, setNewEmail] = useState("");
  const [newName, setNewName] = useState("");
  const [newPassword, setNewPassword] = useState("Demo@123");
  const [newTier, setNewTier] = useState<"Premium" | "Free">("Premium");
  const [newRole, setNewRole] = useState<"User" | "Admin">("User");
  const [creating, setCreating] = useState(false);

  const authHeaders = useCallback((): Record<string, string> => {
    const h: Record<string, string> = { "Content-Type": "application/json" };
    if (authToken) h["Authorization"] = `Bearer ${authToken}`;
    return h;
  }, [authToken]);

  const fetchUsers = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/admin/users", {
        headers: authHeaders(),
        credentials: "include",
      });
      if (!res.ok) throw new Error("Failed to load accounts.");
      const data = await res.json();
      setUsers(data.users || []);
    } catch (err) {
      setBanner({
        kind: "err",
        text: err instanceof Error ? err.message : "Unable to load users.",
      });
    } finally {
      setLoading(false);
    }
  }, [authHeaders]);

  useEffect(() => {
    fetchUsers();
  }, [fetchUsers]);

  async function runAction(
    url: string,
    method: "PATCH" | "DELETE" | "POST",
    body?: Record<string, unknown>
  ) {
    setBanner(null);
    try {
      const res = await fetch(url, {
        method,
        headers: authHeaders(),
        credentials: "include",
        body: body ? JSON.stringify(body) : undefined,
      });
      const data = await res.json();
      if (!res.ok) {
        setBanner({ kind: "err", text: data.detail || "Action failed." });
        return false;
      }
      if (data.users) setUsers(data.users);
      setBanner({ kind: "ok", text: data.message || "Updated successfully." });
      return true;
    } catch {
      setBanner({ kind: "err", text: "Network error communicating with FastAPI." });
      return false;
    }
  }

  async function handleCreateUser(e: React.FormEvent) {
    e.preventDefault();
    setCreating(true);
    const ok = await runAction("/api/admin/users", "POST", {
      email: newEmail,
      name: newName,
      password: newPassword,
      tier: newTier,
      role: newRole,
    });
    setCreating(false);
    if (ok) {
      setNewEmail("");
      setNewName("");
    }
  }

  const proCount = users.filter((u) => u.tier === "Premium").length;
  const freeCount = users.length - proCount;
  const activeCount = users.filter((u) => u.status === "Active").length;

  return (
    <div className="space-y-5">
      {/* Header & Metrics */}
      <div className="glass-card rounded-2xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/15 text-cyan-300">
              <Crown className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-white">
                Privileged Access Manager (Admin Console)
              </h3>
              <p className="text-xs text-slate-400">
                Toggle Free &harr; Premium tiers or provision new Pro accounts in real time
              </p>
            </div>
          </div>
          <button
            onClick={() => runAction("/api/admin/users/reset", "POST")}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-800/80 px-3 py-2 text-xs font-semibold text-slate-200 transition hover:bg-slate-700"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Reset Demo Accounts
          </button>
        </div>

        <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
          {[
            { label: "Total Accounts", val: users.length, color: "text-white" },
            { label: "Premium Seats", val: proCount, color: "text-indigo-300" },
            { label: "Free Accounts", val: freeCount, color: "text-slate-300" },
            { label: "Active Accounts", val: activeCount, color: "text-emerald-400" },
          ].map((m) => (
            <div
              key={m.label}
              className="rounded-xl border border-slate-800 bg-[#070B14]/80 p-3.5"
            >
              <div className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
                {m.label}
              </div>
              <div className={`mt-1 text-2xl font-extrabold ${m.color}`}>{m.val}</div>
            </div>
          ))}
        </div>

        {banner && (
          <div
            className={`mt-4 rounded-xl border px-4 py-2.5 text-xs font-semibold ${
              banner.kind === "ok"
                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                : "border-rose-500/40 bg-rose-500/10 text-rose-300"
            }`}
          >
            {banner.text}
          </div>
        )}
      </div>

      {/* Managed Accounts Table */}
      <div className="glass-card overflow-hidden rounded-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <h4 className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-300">
            <Users className="h-4 w-4 text-indigo-400" />
            Registered Accounts &amp; Live Tier Controls
          </h4>
        </div>

        {loading ? (
          <div className="p-6 text-center text-xs text-slate-400">Loading accounts...</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#070B14]/80 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-5 py-3">Account</th>
                  <th className="px-4 py-3">Role</th>
                  <th className="px-4 py-3">Tier</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-5 py-3 text-right">Real-Time Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {users.map((u) => (
                  <tr key={u.email} className="hover:bg-slate-900/50">
                    <td className="px-5 py-3.5">
                      <div className="font-semibold text-white">{u.name}</div>
                      <div className="font-mono text-[11px] text-slate-400">{u.email}</div>
                    </td>
                    <td className="px-4 py-3.5">
                      <span
                        className={`rounded-md px-2 py-0.5 text-[11px] font-bold ${
                          u.role === "Admin"
                            ? "bg-cyan-500/15 text-cyan-300"
                            : "bg-slate-800 text-slate-300"
                        }`}
                      >
                        {u.role}
                      </span>
                    </td>
                    <td className="px-4 py-3.5">
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[10px] font-extrabold uppercase ${
                          u.tier === "Premium"
                            ? "border-indigo-500/45 bg-indigo-500/15 text-indigo-300"
                            : "border-slate-700 bg-slate-800 text-slate-300"
                        }`}
                      >
                        {u.tier}
                      </span>
                    </td>
                    <td className="px-4 py-3.5">
                      <span
                        className={`rounded-full border px-2.5 py-0.5 text-[10px] font-extrabold uppercase ${
                          u.status === "Active"
                            ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                            : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                        }`}
                      >
                        {u.status}
                      </span>
                    </td>
                    <td className="px-5 py-3.5 text-right">
                      {u.role === "Admin" ? (
                        <span className="inline-flex items-center gap-1 text-[11px] text-slate-500">
                          <ShieldCheck className="h-3.5 w-3.5 text-cyan-400" />
                          Protected Admin
                        </span>
                      ) : (
                        <div className="inline-flex items-center gap-2">
                          <button
                            onClick={() =>
                              runAction(
                                `/api/admin/users/${encodeURIComponent(u.email)}/tier`,
                                "PATCH"
                              )
                            }
                            className="rounded-lg border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-1 text-[11px] font-semibold text-indigo-200 transition hover:bg-indigo-500/30"
                          >
                            {u.tier === "Premium" ? "Downgrade → Free" : "Upgrade → Pro"}
                          </button>
                          <button
                            onClick={() =>
                              runAction(
                                `/api/admin/users/${encodeURIComponent(u.email)}/status`,
                                "PATCH"
                              )
                            }
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] font-semibold text-slate-200 transition hover:bg-slate-700"
                          >
                            {u.status === "Active" ? (
                              <>
                                <UserMinus className="h-3 w-3 text-amber-400" /> Suspend
                              </>
                            ) : (
                              <>
                                <UserCheck className="h-3 w-3 text-emerald-400" /> Activate
                              </>
                            )}
                          </button>
                          <button
                            onClick={() =>
                              runAction(
                                `/api/admin/users/${encodeURIComponent(u.email)}`,
                                "DELETE"
                              )
                            }
                            title="Delete user"
                            className="rounded-lg border border-rose-500/35 bg-rose-500/10 p-1.5 text-rose-300 transition hover:bg-rose-500/25"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Provision New Account Form */}
      <div className="glass-card rounded-2xl p-5">
        <h4 className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-cyan-300">
          <PlusCircle className="h-4 w-4" />
          Provision New Account On The Fly
        </h4>
        <form onSubmit={handleCreateUser} className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <input
            type="email"
            required
            placeholder="ceo.guest@softwarehouse.com"
            value={newEmail}
            onChange={(e) => setNewEmail(e.target.value)}
            className="rounded-xl border border-slate-700 bg-[#070B14] px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
          <input
            type="text"
            required
            placeholder="Full Name"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            className="rounded-xl border border-slate-700 bg-[#070B14] px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
          <input
            type="password"
            required
            placeholder="Temporary Password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            className="rounded-xl border border-slate-700 bg-[#070B14] px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
          <div className="grid grid-cols-2 gap-2">
            <select
              value={newTier}
              onChange={(e) => setNewTier(e.target.value as "Premium" | "Free")}
              className="rounded-xl border border-slate-700 bg-[#070B14] px-2.5 py-2 text-xs text-white focus:border-indigo-500 focus:outline-none"
            >
              <option value="Premium">Premium</option>
              <option value="Free">Free</option>
            </select>
            <select
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as "User" | "Admin")}
              className="rounded-xl border border-slate-700 bg-[#070B14] px-2.5 py-2 text-xs text-white focus:border-indigo-500 focus:outline-none"
            >
              <option value="User">User</option>
              <option value="Admin">Admin</option>
            </select>
          </div>
          <button
            type="submit"
            disabled={creating}
            className="rounded-xl bg-gradient-to-r from-indigo-600 to-cyan-600 px-4 py-2 text-xs font-bold text-white shadow-lg shadow-indigo-500/20 transition hover:from-indigo-500 hover:to-cyan-500 disabled:opacity-60"
          >
            {creating ? "Creating..." : "Create Account"}
          </button>
        </form>
      </div>
    </div>
  );
}
