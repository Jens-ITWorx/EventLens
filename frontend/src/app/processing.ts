export const API = (import.meta.env.VITE_API_BASE_URL ?? (import.meta.env.DEV ? "http://127.0.0.1:8000" : "")).replace(
  /\/$/,
  "",
);
export const endpoint = new URL(API + "/api/analyze", window.location.href);
const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(endpoint.hostname);
export const processingLabel = loopback ? "Local processing" : "Server processing";
export const processingDetail =
  "Files are sent to " + endpoint.origin + " for in-memory analysis. Reports are generated in this browser.";
