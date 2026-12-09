import React from "react";
import ReactDOM from "react-dom/client";
// Fonts are bundled with the app: the CSP allows no remote content.
import "@fontsource-variable/dm-sans";
import "@fontsource-variable/jetbrains-mono";
import "@fontsource-variable/league-spartan";
import App from "./App";

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
