import path from "path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],

  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src")
    }
  },

  server: {
    host: "127.0.0.1",
    port: 5174,
    strictPort: true,

    proxy: {
      "/analyst": {
        target: "http://127.0.0.1:5173",
        changeOrigin: true,
        ws: true
      }
    }
  }
});