import os, re, json, csv, io, time, sys
from datetime import datetime, timedelta, timezone
from urllib.parse import quote
from pathlib import Path
import httpx

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "data"
OUT.mkdir(parents=True, exist_ok=True)

NVD_API_KEY = os.getenv("NVD_API_KEY", "")
GH_TOKEN = os.getenv("GH_SEARCH_TOKEN", "") or os.getenv("GITHUB_TOKEN", "")
CVE_RADAR_FEED_URL = os.getenv("CVE_RADAR_FEED_URL", "")
PAGES_BASE_PATH = os.getenv("PAGES_BASE_PATH", "/").strip() or "/"
BASE_PATH = os.getenv("PAGES_BASE_PATH", "/").strip() or "/"
CVSS_MIN = 9.0
HEADERS = {"User-Agent": "CVE-Radar-Monitor/1.0", "Accept": "application/json"}

def now_utc():
    return datetime.now(timezone.utc)

def get_json(client, url, params=None, headers=None):
    r = client.get(url, params=params, headers=headers or HEADERS, timeout=35)
    r.raise_for_status()
    return r.json()

def cve_refs(cve_id):
    q = quote(cve_id)
    return {
        "nvd": f"https://nvd.nist.gov/vuln/detail/{q}",
        "cisa_kev": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "epss": f"https://www.first.org/epss/?cve={q}",
        "github_poc_search": f"https://github.com/search?q={q}&type=repositories",
        "exploit_db_search": f"https://www.exploit-db.com/search?cve={q}",
        "metasploit_search": f"https://github.com/rapid7/metasploit-framework/search?q={q}",
        "trendai_zdi": {
            "provider": "TrendAI Zero Day Initiative",
            "status": "unverified_search",
            "cve_search_url": f"https://www.zerodayinitiative.com/?s={q}",
            "published_advisories_url": "https://www.zerodayinitiative.com/advisories/published/",
            "note": "Link wyszukiwania dla tego CVE. Nie oznacza potwierdzonego advisory ZDI-CAN; numer advisory należy zweryfikować w publikacji ZDI."
        }
    }

def parse_nvd(cve):
    score, severity, vector = 0.0, "UNKNOWN", ""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        if entries:
            d = entries[0].get("cvssData", {})
            score = float(d.get("baseScore", 0))
            severity = d.get("baseSeverity", entries[0].get("baseSeverity", "UNKNOWN"))
            vector = d.get("vectorString", "")
            break
    description = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    products = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for match in node.get("cpeMatch", []):
                products.append(match.get("criteria", ""))
    cwes = []
    for weakness in cve.get("weaknesses", []):
        for d in weakness.get("description", []):
            if d.get("lang") == "en":
                cwes.append(d.get("value", ""))
    return {
        "cve_id": cve.get("id"), "title": cve.get("id", ""), "description": description,
        "cvss": score, "severity": severity, "vector": vector,
        "published": cve.get("published", ""), "modified": cve.get("lastModified", ""),
        "vendor_product": ", ".join(products[:8]), "cwe": sorted(set(cwes))
    }

def fetch_nvd(client):
    end = now_utc()
    start = end - timedelta(hours=30)
    params = {
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": 2000
    }
    headers = dict(HEADERS)
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY
    data = get_json(client, "https://services.nvd.nist.gov/rest/json/cves/2.0", params, headers)
    return [parse_nvd(x.get("cve", {})) for x in data.get("vulnerabilities", [])]

def fetch_kev(client):
    data = get_json(client, "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    return {x.get("cveID"): x for x in data.get("vulnerabilities", [])}

def fetch_epss(client, cve_id):
    try:
        data = get_json(client, "https://api.first.org/data/v1/epss", {"cve": cve_id})
        rows = data.get("data", [])
        if rows:
            return {"score": float(rows[0]["epss"]), "percentile": float(rows[0].get("percentile", 0))}
    except Exception as e:
        return {"error": str(e)}
    return None

def github_search(client, cve_id, repo=None):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": HEADERS["User-Agent"]}
    if GH_TOKEN:
        headers["Authorization"] = f"Bearer {GH_TOKEN}"
    query = f'"{cve_id}"'
    if repo:
        query += f" repo:{repo}"
    try:
        data = get_json(client, "https://api.github.com/search/code", {"q": query, "per_page": 10}, headers)
        return [{"name": x.get("name"), "path": x.get("path"), "url": x.get("html_url"),
                 "repository": x.get("repository", {}).get("full_name")} for x in data.get("items", [])[:10]]
    except Exception:
        # Do not label generic repository mentions as Metasploit modules.
        if repo:
            return []
        # For broad PoC discovery, repository mentions are weaker leads and
        # are explicitly tagged as such for analyst validation.
        try:
            data = get_json(client, "https://api.github.com/search/repositories",
                            {"q": f'"{cve_id}" exploit OR poc', "per_page": 10, "sort": "updated"}, headers)
            return [{"name": x.get("full_name"), "url": x.get("html_url"),
                     "description": x.get("description"), "evidence_type": "repository_mention"} for x in data.get("items", [])[:10]]
        except Exception:
            return []

def fetch_exploitdb_index(client):
    url = "https://raw.githubusercontent.com/offensive-security/exploitdb/master/files_exploits.csv"
    try:
        r = client.get(url, timeout=40)
        r.raise_for_status()
        return r.text
    except Exception:
        return ""

def exploitdb_matches(csv_text, cve_id):
    if not csv_text:
        return []
    matches = []
    try:
        for row in csv.DictReader(io.StringIO(csv_text)):
            hay = " ".join(str(v) for v in row.values())
            if cve_id.lower() in hay.lower():
                matches.append({
                    "id": row.get("id"), "description": row.get("description"),
                    "date": row.get("date_published"), "type": row.get("type"),
                    "url": f"https://www.exploit-db.com/exploits/{row.get('id')}" if row.get("id") else "https://www.exploit-db.com/"
                })
    except Exception:
        return []
    return matches[:10]

def fetch_cveradar(client):
    if not CVE_RADAR_FEED_URL:
        return [], "not_configured"
    try:
        r = client.get(CVE_RADAR_FEED_URL, timeout=30, follow_redirects=True)
        r.raise_for_status()
        if "json" in r.headers.get("content-type", "") or r.text.lstrip().startswith(("[", "{")):
            data = r.json()
            if isinstance(data, list):
                rows = data
            else:
                rows = data.get("items", data.get("vulnerabilities", data.get("results", [])))
            return rows, "ok"
        return [], "unsupported_feed_format"
    except Exception as e:
        return [], f"error: {type(e).__name__}: {e}"

def github_url_search(cve_id, repo):
    return f"https://github.com/{repo}/search?q={quote(cve_id)}"

def enrich(client, item, kev, exploit_csv, radar_ids):
    cid = item["cve_id"]
    kev_item = kev.get(cid)
    epss = fetch_epss(client, cid)
    github = github_search(client, cid)
    metasploit = github_search(client, cid, "rapid7/metasploit-framework")
    exploitdb = exploitdb_matches(exploit_csv, cid)
    refs = cve_refs(cid)
    refs["github_poc"] = github
    refs["exploit_db"] = {
        "matches": exploitdb,
        "search_url": refs["exploit_db_search"],
        "status": "match_found" if exploitdb else "no_index_match"
    }
    refs["metasploit"] = {
        "matches": metasploit,
        "search_url": refs["metasploit_search"],
        "status": "match_found" if metasploit else "no_module_match"
    }
    sources = ["NVD", "FIRST EPSS" if epss and "error" not in epss else ""]
    if kev_item: sources.append("CISA KEV")
    if cid in radar_ids: sources.append("CVE Radar")
    if github: sources.append("GitHub")
    if exploitdb: sources.append("Exploit-DB")
    if metasploit: sources.append("Metasploit")
    return {
        **item, "epss": epss, "cisa_kev": bool(kev_item),
        "kev_details": kev_item or None,
        "exploitation_status": "known_exploited_in_wild" if kev_item else "not_confirmed_by_cisa_kev",
        "references": refs, "sources": [s for s in sources if s],
        "exploit_evidence": {
            "github_poc_count": len(github), "exploit_db_count": len(exploitdb),
            "metasploit_match_count": len(metasploit)
        }
    }

def write_new_critical(new_items):
    # Consumed by scanner/send_push.mjs in the same GitHub Actions run.
    (OUT / "new-critical.json").write_text(
        json.dumps(new_items, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def main():
    status = {"generated_at": now_utc().isoformat(), "cvss_threshold": CVSS_MIN,
              "timezone": "Europe/Warsaw", "sources": {}, "errors": []}
    with httpx.Client(follow_redirects=True) as client:
        try:
            nvd_items = fetch_nvd(client)
            status["sources"]["NVD"] = "ok"
        except Exception as e:
            nvd_items = []
            status["sources"]["NVD"] = "error"
            status["errors"].append(f"NVD: {type(e).__name__}: {e}")
        try:
            kev = fetch_kev(client)
            status["sources"]["CISA_KEV"] = "ok"
        except Exception as e:
            kev = {}
            status["sources"]["CISA_KEV"] = "error"
            status["errors"].append(f"CISA KEV: {type(e).__name__}: {e}")
        try:
            radar_rows, radar_status = fetch_cveradar(client)
            status["sources"]["CVE_Radar"] = radar_status
        except Exception as e:
            radar_rows, radar_status = [], f"error: {e}"
            status["sources"]["CVE_Radar"] = radar_status
        radar_ids = set()
        for row in radar_rows:
            cid = row.get("cve_id") or row.get("cve") or row.get("id")
            if cid:
                radar_ids.add(str(cid).upper())
        try:
            exploit_csv = fetch_exploitdb_index(client)
            status["sources"]["Exploit_DB"] = "ok" if exploit_csv else "unavailable"
        except Exception as e:
            exploit_csv = ""
            status["sources"]["Exploit_DB"] = "error"
            status["errors"].append(f"Exploit-DB: {e}")

        candidates = [x for x in nvd_items if x.get("cve_id") and x.get("cvss", 0) >= CVSS_MIN]
        # CVE Radar may surface CVEs outside the NVD publication lookback. Keep
        # only those also present in this NVD result set to preserve CVSS authority.
        enriched = [enrich(client, x, kev, exploit_csv, radar_ids) for x in candidates]
        enriched.sort(key=lambda x: (x.get("cvss", 0), x.get("published", "")), reverse=True)

    old_file = OUT / "vulnerabilities.json"
    old = {}
    if old_file.exists():
        try:
            old_data = json.loads(old_file.read_text())
            old = {x["cve_id"]: x for x in old_data.get("items", [])}
        except Exception:
            old = {}
    new_critical = [x for x in enriched if x["cve_id"] not in old]
    output = {
        "generated_at": now_utc().isoformat(),
        "timezone": "Europe/Warsaw",
        "cvss_threshold": CVSS_MIN,
        "count": len(enriched),
        "items": enriched
    }
    old_file.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
    status["processed"] = len(enriched)
    status["new_critical"] = len(new_critical)
    status["errors"] = status["errors"]
    (OUT / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2), encoding="utf-8")
    write_new_critical(new_critical)
    print(json.dumps({"processed": len(enriched), "new_critical": len(new_critical), "status": status}, ensure_ascii=False))

if __name__ == "__main__":
    main()
