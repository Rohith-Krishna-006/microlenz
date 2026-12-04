import * as React from "react";
import * as ReactDOMClient from "react-dom/client";
import { USE_MOCK_DATA } from "@microlenz/config";
import { App } from "@/app/App";
import { seedStatsHistory } from "@/data/mock/stats";
import "@/styles/index.css";

if (USE_MOCK_DATA) seedStatsHistory();

const rootElement = document.getElementById("root");
if (!rootElement) {
  throw new Error("Root element #root not found");
}
ReactDOMClient.createRoot(rootElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
