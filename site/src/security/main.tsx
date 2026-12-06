import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { SecurityPage } from "./SecurityPage";
import "../index.css";

const root = document.getElementById("root");
if (!root) throw new Error("#root is missing from security/index.html");

createRoot(root).render(
  <StrictMode>
    <SecurityPage />
  </StrictMode>,
);
