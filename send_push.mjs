import fs from "node:fs";
import webpush from "web-push";

const worker = (process.env.PUSH_WORKER_URL || "").replace(/\/+$/, "");
const admin = process.env.PUSH_ADMIN_TOKEN || "";
const publicKey = process.env.VAPID_PUBLIC_KEY || "";
const privateKey = process.env.VAPID_PRIVATE_KEY || "";
const subject = process.env.VAPID_CLAIMS_EMAIL || "mailto:security@example.com";
const file = new URL("../docs/data/new-critical.json", import.meta.url);

if (!fs.existsSync(file)) {
  console.log("No new critical CVE file; nothing to notify.");
  process.exit(0);
}
const items = JSON.parse(fs.readFileSync(file, "utf8"));
if (!items.length) {
  console.log("No new critical CVEs; no push notifications.");
  process.exit(0);
}
if (!worker || !admin || !publicKey || !privateKey) {
  console.log("Push configuration incomplete; skipped notifications.");
  process.exit(0);
}

webpush.setVapidDetails(subject, publicKey, privateKey);
const response = await fetch(`${worker}/admin/subscriptions`, {
  headers: { Authorization: `Bearer ${admin}` }
});
if (!response.ok) {
  throw new Error(`Worker subscription API returned ${response.status}: ${await response.text()}`);
}
const { subscriptions = [] } = await response.json();
console.log(`Sending ${items.length} new critical CVE alert(s) to ${subscriptions.length} device(s).`);

for (const item of items) {
  const payload = JSON.stringify({
    title: `Nowa krytyczna podatność: ${item.cve_id}`,
    body: `CVSS ${Number(item.cvss).toFixed(1)} · CISA KEV: ${item.cisa_kev ? "TAK" : "NIE"}`,
    url: `./?cve=${encodeURIComponent(item.cve_id)}`,
    tag: item.cve_id
  });
  for (const subscription of subscriptions) {
    try {
      await webpush.sendNotification(subscription, payload, { TTL: 3600 });
    } catch (error) {
      console.error(`Push failed for ${item.cve_id}: ${error.statusCode || ""} ${error.message}`);
    }
  }
}
