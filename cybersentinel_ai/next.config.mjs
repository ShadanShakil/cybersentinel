/** @type {import('next').NextConfig} */
const nextConfig = {
  // In local development, proxy /api/* requests to the local FastAPI uvicorn server.
  // In production on Vercel, vercel.json routes /api/* directly to api/index.py.
  async rewrites() {
    return process.env.NODE_ENV === "development"
      ? [
          {
            source: "/api/:path*",
            destination: "http://127.0.0.1:8000/api/:path*",
          },
        ]
      : [];
  },
};

export default nextConfig;
