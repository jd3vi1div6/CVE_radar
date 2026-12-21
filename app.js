const cfg = window.CVE_RADAR_CONFIG || {};
let allItems = [];
let workerConfig = null;

const $ = id => document.getElementById(id);
const esc = value => String(value ?? "").replace(/[&<>"']/g, c => ({
  "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"
}[c]));
const dateText = value => {
  if (!value) return "Data nieznana";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : d.toLocaleString("pl-PL", {dateStyle:"medium", timeStyle:"short"});
};

async function loadData() {
  $("refreshBtn").disabled = true;
  try {
    const [dataResp, statusResp] = await Promise.all([
      fetch(cfg.dataUrl + "?t=" + Date.now(), {cache:"no-store"}),
      fetch(cfg.statusUrl + "?t=" + Date.now(), {cache:"no-store"}).catch(() => null)
    ]);
    if (!dataResp.ok) throw new Error("Nie udało się pobrać danych CVE.");
    const data = await dataResp.json();
    allItems = data.items || [];
    $("updatedAt").textContent = "Aktualizacja: " + dateText(data.generated_at);
    $("countAll").textContent = allItems.length;
    $("countKev").textContent = allItems.filter(x => x.cisa_kev).length;
    $("countPoc").textContent = allItems.filter(x => (x.exploit_evidence?.github_poc_count || 0) > 0).length;
    if (statusResp?.ok) renderSourceStatus(await statusResp.json());
    renderList();
    const cve = new URLSearchParams(location.search).get("cve");
    if (cve) {
      const match = allItems.find(x => x.cve_id === cve);
      if (match) showDetail(match);
    }
  } catch (e) {
    $("list").innerHTML = `<div class="empty error">${esc(e.message)}</div>`;
  } finally {
    $("refreshBtn").disabled = false;
  }
}

function renderSourceStatus(status) {
  const entries = Object.entries(status.sources || {});
  $("sourceStatus").innerHTML = entries.map(([name, value]) => {
    const ok = value === "ok";
    return `<div class="source"><i class="${ok ? "ok" : "warn"}"></i><span>${esc(name.replaceAll("_"," "))}</span><small>${esc(value)}</small></div>`;
  }).join("") || "<p>Status źródeł pojawi się po pierwszym skanie.</p>";
}

function renderList() {
  const q = $("searchInput").value.toLowerCase().trim();
  const kevOnly = $("kevOnly").checked;
  const items = allItems.filter(x => {
    const text = `${x.cve_id} ${x.title} ${x.description} ${x.vendor_product}`.toLowerCase();
    return (!q || text.includes(q)) && (!kevOnly || x.cisa_kev);
  });
  $("resultCount").textContent = `${items.length} wyników`;
  if (!items.length) {
    $("list").innerHTML = `<div class="empty">Brak podatności spełniających filtry.</div>`;
    return;
  }
  $("list").innerHTML = items.map(x => `
    <button class="vuln-card" data-cve="${esc(x.cve_id)}">
      <div class="vuln-top"><strong>${esc(x.cve_id)}</strong><span class="cvss">${Number(x.cvss).toFixed(1)}</span></div>
      <div class="vuln-desc">${esc(x.description || x.title || "Brak opisu")}</div>
      <div class="chips">
        ${x.cisa_kev ? '<span class="chip red">CISA KEV</span>' : '<span class="chip">KEV: nie</span>'}
        ${(x.exploit_evidence?.github_poc_count || 0) ? '<span class="chip amber">GitHub PoC</span>' : ""}
        ${(x.exploit_evidence?.exploit_db_count || 0) ? '<span class="chip amber">Exploit-DB</span>' : ""}
        ${(x.exploit_evidence?.metasploit_match_count || 0) ? '<span class="chip amber">Metasploit</span>' : ""}
      </div>
      <div class="vuln-date">${esc(x.vendor_product || "Produkt do ustalenia")} · ${esc(dateText(x.published))}</div>
    </button>`).join("");
  document.querySelectorAll(".vuln-card").forEach(el => {
    el.addEventListener("click", () => {
      const item = allItems.find(x => x.cve_id === el.dataset.cve);
      if (item) showDetail(item);
    });
  });
}

function link(label, url) {
  if (!url) return "";
  return `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)} ↗</a>`;
}

function showDetail(x) {
  const r = x.references || {};
  const zdi = r.trendai_zdi || {};
  const github = r.github_poc || [];
  const exploitdb = r.exploit_db || {};
  const metasploit = r.metasploit || {};
  $("detailContent").innerHTML = `
    <div class="detail-title"><div><h2>${esc(x.cve_id)}</h2><p>${esc(x.severity)} · ${esc(dateText(x.published))}</p></div><b>${Number(x.cvss).toFixed(1)}</b></div>
    <p class="detail-desc">${esc(x.description || "Brak opisu.")}</p>
    <div class="detail-grid">
      <div><small>CISA KEV</small><strong>${x.cisa_kev ? "TAK" : "NIE"}</strong></div>
      <div><small>EPSS</small><strong>${x.epss?.score != null ? (x.epss.score*100).toFixed(2)+"%" : "Brak danych"}</strong></div>
      <div><small>GitHub PoC</small><strong>${github.length}</strong></div>
      <div><small>Exploitation</small><strong>${x.cisa_kev ? "Potwierdzone KEV" : "Niepotwierdzone"}</strong></div>
    </div>
    <h3>TrendAI Threat Intelligence / ZDI</h3>
    <div class="reference-box">
      <span class="status-tag">${esc(zdi.status || "search_only")}</span>
      <p>${esc(zdi.note || "Referencje do weryfikacji.")}</p>
      ${link("Wyszukaj CVE w TrendAI ZDI", zdi.cve_search_url)}
      ${link("ZDI Published Advisories", zdi.published_advisories_url)}
    </div>
    <h3>Exploity i publiczne referencje</h3>
    <div class="reference-list">
      ${link("NVD", r.nvd)}
      ${link("CISA KEV", r.cisa_kev)}
      ${link("FIRST EPSS", r.epss)}
      ${link("GitHub — wyszukiwanie PoC", r.github_poc_search)}
      ${link("Exploit-DB", exploitdb.search_url || r.exploit_db_search)}
      ${link("Metasploit", metasploit.search_url || r.metasploit_search)}
      ${github.map(g => link(g.repository || g.name || "GitHub result", g.url)).join("")}
      ${(exploitdb.matches || []).map(e => link(`Exploit-DB #${e.id}: ${e.description || ""}`, e.url)).join("")}
      ${(metasploit.matches || []).map(e => link(e.repository || e.name || "Metasploit match", e.url)).join("")}
    </div>
    <h3>Opis produktu</h3><p class="muted">${esc(x.vendor_product || "Brak danych o produkcie w rekordzie NVD.")}</p>
    <p class="muted">Wyniki repozytoriów są kandydatami do analizy. Tylko obecność w CISA KEV jest tu traktowana jako sygnał potwierdzonego wykorzystania.</p>
  `;
  $("detailDialog").showModal();
}

function urlBase64ToUint8Array(base64String) {
  const padding = "=".repeat((4 - base64String.length % 4) % 4);
  const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(base64);
  return Uint8Array.from([...raw].map(c => c.charCodeAt(0)));
}

async function setupPush() {
  const status = $("pushStatus");
  try {
    if (!("serviceWorker" in navigator) || !("PushManager" in window)) {
      status.textContent = "Ta przeglądarka nie obsługuje Web Push.";
      return;
    }
    if (!cfg.workerUrl || cfg.workerUrl.includes("YOUR_WORKER")) {
      status.textContent = "Najpierw skonfiguruj adres Cloudflare Worker w docs/config.js.";
      return;
    }
    if (window.matchMedia("(display-mode: standalone)").matches === false && !navigator.standalone) {
      status.textContent = "Na iPhonie najpierw wybierz Safari → Udostępnij → Dodaj do ekranu początkowego, a potem uruchom ikonę.";
      return;
    }
    const permission = await Notification.requestPermission();
    if (permission !== "granted") {
      status.textContent = "Brak zgody na powiadomienia.";
      return;
    }
    const reg = await navigator.serviceWorker.register("./sw.js");
    const configResp = await fetch(cfg.workerUrl + "/config");
    if (!configResp.ok) throw new Error("Nie można pobrać konfiguracji push z Workera.");
    workerConfig = await configResp.json();
    if (!workerConfig.vapidPublicKey) throw new Error("Brak VAPID public key w Workerze.");
    let subscription = await reg.pushManager.getSubscription();
    if (!subscription) {
      subscription = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(workerConfig.vapidPublicKey)
      });
    }
    const response = await fetch(cfg.workerUrl + "/subscribe", {
      method: "POST",
      headers: {"content-type":"application/json"},
      body: JSON.stringify({subscription})
    });
    if (!response.ok) throw new Error("Nie udało się zapisać subskrypcji.");
    status.textContent = "Powiadomienia aktywne na tym urządzeniu.";
    $("enablePush").textContent = "Aktywne ✓";
    $("enablePush").disabled = true;
  } catch (e) {
    status.textContent = e.message || "Nie udało się włączyć powiadomień.";
  }
}

$("refreshBtn").addEventListener("click", loadData);
$("searchInput").addEventListener("input", renderList);
$("kevOnly").addEventListener("change", renderList);
$("enablePush").addEventListener("click", setupPush);
$("closeDialog").addEventListener("click", () => $("detailDialog").close());

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("./sw.js").catch(console.error);
}
loadData();
