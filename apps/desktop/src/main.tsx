import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource-variable/geist";
import "@xterm/xterm/css/xterm.css";
import "./terminal/fonts";
import "./app.css";
import { App } from "./App";
import { toast } from "./components/Snackbar";
import { errorMessage } from "./ipc/types";
import { tr } from "./i18n";

const root = document.getElementById("root");
if (!root) throw new Error("#root missing");

// A drop nobody handled must never navigate the webview to the dropped file.
for (const type of ["dragover", "drop"] as const) {
  window.addEventListener(type, (e) => e.preventDefault());
}

// A failed action nobody caught used to do nothing visible ("the click does not work").
// Show it as an error notice, which stays until closed and has a Copy button.
window.addEventListener("unhandledrejection", (e) => {
  const reason: unknown = e.reason;
  if (reason instanceof DOMException && reason.name === "AbortError") return;
  toast(tr("Something went wrong: {message}", { message: errorMessage(reason) }), "error");
});

createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
