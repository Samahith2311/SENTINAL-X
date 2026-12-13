/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        bg: "var(--bg)",
        surface: "var(--surface)",
        raised: "var(--raised)",
        border: "var(--border)",
        scrim: "var(--scrim)",
        text: "var(--text)",
        muted: "var(--muted)",
        neon: "var(--neon)",
        neonText: "var(--neon-text)",
        coral: "var(--coral)",
        warm: "var(--warm)",
        success: "var(--success)",
        warning: "var(--warning)",
        critical: "var(--critical)",
      },
      fontFamily: {
        sans: ["IBM Plex Sans", "system-ui", "sans-serif"],
        mono: ["IBM Plex Mono", "monospace"],
      },
      borderRadius: {
        sm: "4px",
        DEFAULT: "6px",
      },
    },
  },
  plugins: [],
};
