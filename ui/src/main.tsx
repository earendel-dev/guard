import React from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { ReviewOnly, type Viewer } from "./ReviewOnly";
import "./style.css";
const viewer = (window.go?.main as {ReportViewer?:Viewer} | undefined)?.ReportViewer;
createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    {viewer ? <ReviewOnly viewer={viewer} /> : <App />}
  </React.StrictMode>,
);
