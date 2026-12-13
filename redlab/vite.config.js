import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// REDLAB_BASE_PATH sets the public base path (default "/", for the :9000 two-port setup).
// Set it to "/attack/" to build the copy FastAPI serves at /attack/. A non-root build
// goes to dist-attack/ by default so it never overwrites the two-port dist/.
function normaliseBase(value) {
  let base = (value || "/").trim();
  if (!base.startsWith("/")) base = `/${base}`;
  if (!base.endsWith("/")) base = `${base}/`;
  return base;
}

const base = normaliseBase(process.env.REDLAB_BASE_PATH);

export default defineConfig({
  base,
  plugins: [react()],
  build: {
    outDir: base === "/" ? "dist" : "dist-attack",
  },
  server: {
    host: true,
    port: 9000,
  },
});
