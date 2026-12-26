import React from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";
import { App } from "./app/App";
import { readSettings } from "./app/model";
import { applyTheme } from "./app/theme";
import "@fontsource-variable/archivo/wdth.css";
import "@fontsource-variable/geist-mono";

const rootElement = document.getElementById("root");
if (!rootElement) throw new Error("App root element was not found");

applyTheme(readSettings().theme); // before the first paint
createRoot(rootElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
