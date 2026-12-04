import { fileURLToPath, URL } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  base: "/analyst/",
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) },
  },
  // Pre-bundle ECharts, ECharts-GL and the React wrapper together so they share one ECharts instance.
  optimizeDeps: { include: ['echarts', 'echarts-gl', 'echarts-for-react'] },
  server: { port: 5173, open: true },
  build: { chunkSizeWarningLimit: 2500 },
});
