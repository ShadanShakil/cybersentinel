# 🛡️ CyberSentinel AI — Autonomous Digital Security & Privacy Auditor

**CyberSentinel AI** is a modern, **Vercel-ready full-stack web application** combining a sleek **Next.js (App Router) + Tailwind CSS + Recharts** executive dashboard with a **Python FastAPI** serverless AI backend (`scikit-learn`, `pandas`, `requests`).

Built around a **State-Driven ReAct (Reason + Act) AI Agent** following the **PEAS** framework, CyberSentinel AI runs passive, non-destructive security & privacy audits mapped to **OWASP Top 10 (2021)** in under 10 seconds.

---

## 🏗️ Vercel Monorepo Architecture

```text
cybersentinel_ai/
├── vercel.json                 # Routes /api/* to FastAPI serverless function
├── next.config.mjs             # Local dev proxy (/api/* -> 127.0.0.1:8000)
├── requirements.txt            # fastapi, uvicorn, scikit-learn, pandas, requests, pydantic
├── package.json                # Next.js, React, Tailwind CSS, Recharts, Lucide
├── api/
│   ├── index.py                # FastAPI entrypoint (CORS, REST endpoints, cookie/Bearer auth)
│   ├── agent.py                # ReAct Agent (Perception -> Reasoning -> Action -> Prediction -> Reporting)
│   ├── ml_model.py             # Synthetic dataset + Decision Tree Classifier & explainability
│   ├── auth.py                 # Hardcoded demo auth + HMAC-SHA256 JWT-style session + Admin manager
│   ├── scanners/
│   │   ├── header_scanner.py   # Passive HTTP header, HTTPS, cookie flags & CORS checks
│   │   └── secret_scanner.py   # Regex scanner for API keys, passwords, emails, CNIC/SSN & static sinks
│   └── utils/
│       ├── demo_data.py        # 5 standardized one-click offline demo scenarios
│       └── remediation.py      # OWASP Top 10 catalog, copy-paste playbooks & HTML/MD/CSV exporters
└── app/                        # Next.js App Router frontend
    ├── layout.tsx
    ├── page.tsx                # Main executive dashboard & audit runner
    ├── globals.css
    ├── types.ts                # Shared TypeScript interfaces
    └── components/
        ├── Navbar.tsx          # Brand logo, tier badge (FREE / PRO / ADMIN), Login modal & demo drawer
        ├── KpiCards.tsx        # Health Score, Risk Tier, Findings Count, Execution Time
        ├── ChartsPanel.tsx     # Health Gauge, OWASP Bar/Radar, Severity Donut, ML Feature Importance
        ├── ReasoningTrace.tsx  # ReAct timeline (Perception -> Reasoning -> Action -> Prediction)
        ├── FindingsTable.tsx   # OWASP A01–A10 grid, redacted evidence & copy-paste remediation snippets
        └── AdminPanel.tsx      # Admin-only account manager (toggle Free <-> Premium, provision users)
```

---

## 🧠 AI Paradigm (PEAS & ReAct Loop)

| PEAS Dimension | Implementation |
|---|---|
| **Performance Measure** | Accurate risk tier (`Low` / `Medium` / `High`), calibrated `0–100` Health Score, `< 10s` latency, zero destructive actions, full ML explainability. |
| **Environment** | Live HTTP/HTTPS web targets and uploaded config/code/log files (`.env`, `.py`, `.js`, `.txt`, `.log`, `.json`, `.yaml`). |
| **Actuators** | FastAPI passive scanner dispatcher, scikit-learn Decision Tree Classifier, OWASP Top 10 mapper, Remediation Playbook & Report Exporter. |
| **Sensors** | HTTP response headers/status/cookies and uploaded plaintext file streams. |

---

## 🚀 Local Development & Vercel Deployment

### Run Locally (2 Terminals)
```bash
cd cybersentinel_ai

# 1. Install backend & frontend dependencies
pip install -r requirements.txt
npm install

# 2. Start FastAPI backend on port 8000
uvicorn api.index:app --reload --port 8000

# 3. In a second terminal, start Next.js frontend on port 3000
npm run dev
```
Open **http://localhost:3000** — Next.js automatically proxies `/api/*` to FastAPI on port `8000`.

### Deploy to Vercel (Zero Config)
Push `cybersentinel_ai/` to GitHub and import into Vercel (or run `vercel --prod`). `vercel.json` automatically mounts `api/index.py` as a Python Serverless Function under `/api/*`.

---

## 🔐 Freemium Model & Demo Credentials

| Role | Access Tier | Email | Password |
|---|---|---|---|
| **Guest** | Free Demo | _(Immediate access — no login required)_ | — |
| **Admin** | Admin (All Pro + Access Manager) | `admin@cybersentinel.ai` | `Admin@123` |
| **Pro User** | Premium | `pro@cybersentinel.ai` | `Pro@123` |
| **SecOps Lead** | Premium | `analyst@cybersentinel.ai` | `Analyst@123` |
| **Starter User** | Free | `starter@cybersentinel.ai` | `Free@123` |

---

## ⚡ 5 Built-In Offline Demo Scenarios
1. **Well-Secured Enterprise Site** (`Low Risk`)
2. **Misconfigured Startup Web App** (`High Risk`)
3. **Leaky `.env` Configuration File** (`Critical Secrets`)
4. **Application Log with Exposed PII** (`PII & Log Leak`)
5. **Invalid / Unreachable Input** (`Graceful Error Handling`)
