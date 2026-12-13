import { useState, useEffect } from "react";

export function useTheme() {
  const [theme, setThemeState] = useState(() => {
    try {
      return localStorage.getItem("sx_theme") || "system";
    } catch {
      return "system";
    }
  });

  useEffect(() => {
    try {
      if (theme === "system") {
        localStorage.removeItem("sx_theme");
        document.documentElement.removeAttribute("data-theme");
      } else {
        localStorage.setItem("sx_theme", theme);
        document.documentElement.setAttribute("data-theme", theme);
      }
    } catch {
      // localStorage unavailable in some contexts
    }
  }, [theme]);

  const toggleTheme = () => {
    setThemeState((prev) => {
      if (prev === "system") return "light";
      if (prev === "light") return "dark";
      return "system";
    });
  };

  return { theme, setTheme: setThemeState, toggleTheme };
}
