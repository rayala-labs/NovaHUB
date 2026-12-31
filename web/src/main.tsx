import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { ConfirmHost } from "./components/ConfirmHost";
import { HelpdeskHost } from "./components/HelpdeskActions";
import "./styles/nova-tokens.css";
import "./styles/theme.css";
import "./styles/shell.css";
import "./styles/charts.css";
import "./styles/panels.css";
import "./styles/typography.css";
import "./styles/ui-standard.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
    <ConfirmHost />
    <HelpdeskHost />
  </StrictMode>
);
