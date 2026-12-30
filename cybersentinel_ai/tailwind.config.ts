import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        navy: {
          950: "#070B14",
          900: "#0B1120",
          850: "#0F172A",
          800: "#111827",
          700: "#1E293B",
        },
      },
      boxShadow: {
        glow: "0 0 32px -8px rgba(99, 102, 241, 0.35)",
      },
    },
  },
  plugins: [],
};

export default config;
