// Public configuration only. This file is safe to publish.
// Set workerUrl to your deployed Cloudflare Worker URL.
window.CVE_RADAR_CONFIG = {
  workerUrl: "https://YOUR_WORKER_NAME.YOUR_SUBDOMAIN.workers.dev",
  dataUrl: "./data/vulnerabilities.json",
  statusUrl: "./data/status.json"
};
