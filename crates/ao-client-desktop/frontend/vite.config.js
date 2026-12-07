import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

// Tauri serves the built assets from a custom protocol, so asset URLs must be
// relative. The dev server is fixed to 5173 to match tauri.conf.json devUrl.
export default defineConfig({
  plugins: [vue()],
  base: "./",
  clearScreen: false,
  server: {
    port: 5173,
    strictPort: true,
  },
  build: {
    target: "chrome105",
    outDir: "dist",
    emptyOutDir: true,
  },
});
