import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "CyberSentinel AI — Autonomous Digital Security & Privacy Auditor",
  description:
    "State-driven ReAct AI Agent & explainable Decision Tree security auditor mapped to OWASP Top 10.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#070B14] font-sans text-slate-100 antialiased selection:bg-indigo-500/30 selection:text-indigo-200">
        {children}
      </body>
    </html>
  );
}
