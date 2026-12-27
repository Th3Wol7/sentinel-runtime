import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// base: relative so the build works from any path (GitHub Pages subdir, file://).
export default defineConfig({
  base: "./",
  plugins: [react()],
});
