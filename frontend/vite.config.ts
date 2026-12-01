import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The FastAPI backend runs separately (`uvicorn` on port 8080, see backend/README).
// Proxying keeps the browser on one origin, so no CORS setup is needed.
const apiTarget = process.env.FP_API_URL ?? 'http://127.0.0.1:8080';

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': { target: apiTarget, changeOrigin: true },
      '/ws': { target: apiTarget.replace(/^http/, 'ws'), ws: true, changeOrigin: true },
    },
  },
});
