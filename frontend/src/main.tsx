import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/tokens.css";
import "./styles/app.css";
import { App } from "./App";

// Set the theme attribute before first paint so the CSS-var shell (rail, top bar)
// matches the chosen theme from frame one — otherwise it flashes the dark default.
document.documentElement.setAttribute("data-theme", localStorage.getItem("sentinel.theme") || "dark");

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
