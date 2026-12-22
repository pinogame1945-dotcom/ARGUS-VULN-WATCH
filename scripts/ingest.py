#!/usr/bin/env python3
"""ARGUS-VULN-WATCH minimal ingest.

Polls CVEProject/cvelistV5 for changed CVE records since the last
checkpoint, keeps only records matching the vendor ledger
(vendors.json), accumulates them in data/ledger.json and regenerates
index.html. No AI in the path: extraction and rendering are mechanical.

Checkpoint rule: the checkpoint fetchTime stored in the ledger only advances
in a commit that also changes ledger items. Runs with no matching
change write nothing, so the workflow commits nothing; the next run
simply re-compares from the same checkpoint.
"""
import concurrent.futures
import datetime as dt
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER_PATH = os.path.join(ROOT, "data", "ledger.json")
VENDORS_PATH = os.path.join(ROOT, "vendors.json")
INDEX_PATH = os.path.join(ROOT, "index.html")
DELTA_LOG = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
LOOKBACK_HOURS = float(os.environ.get("LOOKBACK_HOURS", "24"))


def now_iso():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def http_json(url, timeout=30):
    headers = {"Accept": "application/vnd.github+json",
               "User-Agent": "ARGUS-VULN-WATCH"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def norm(s):
    return re.sub(r"[^a-z0-9]+", " ", str(s or "").lower()).strip()


def load_vendors():
    with open(VENDORS_PATH, encoding="utf-8") as f:
        data = json.load(f)
    cna_map, alias_map = {}, {}
    for v in data["vendors"]:
        for c in v.get("cna", []):
            cna_map[c.lower()] = v
        for a in v.get("aliases", []):
            alias_map[norm(a)] = v
    return cna_map, alias_map


def extract_cvss(containers):
    best = None
    pools = []
    cna = containers.get("cna", {})
    pools.append(cna.get("metrics", []))
    for adp in containers.get("adp", []):
        pools.append(adp.get("metrics", []))
    for metrics in pools:
        for m in metrics or []:
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                c = m.get(key)
                if c and c.get("baseScore") is not None:
                    cand = {"score": c["baseScore"],
                            "severity": c.get("baseSeverity"),
                            "vector": c.get("vectorString"),
                            "version": key.replace("cvssV", "").replace("_", ".")}
                    if best is None or cand["score"] > best["score"]:
                        best = cand
        if best:
            return best  # prefer CNA metrics over ADP enrichment
    return best


def extract_kev(containers):
    for adp in containers.get("adp", []):
        for m in adp.get("metrics", []) or []:
            other = m.get("other") or {}
            if other.get("type") == "kev":
                content = other.get("content") or {}
                return {"date_added": content.get("dateAdded"),
                        "reference": content.get("reference")}
    return None


def extract_ssvc(containers):
    for adp in containers.get("adp", []):
        for m in adp.get("metrics", []) or []:
            other = m.get("other") or {}
            if other.get("type") == "ssvc":
                content = other.get("content") or {}
                options = {}
                for o in content.get("options", []) or []:
                    options.update(o)
                return {"timestamp": content.get("timestamp"),
                        "options": options}
    return None


def record_url(cve_id):
    m = re.match(r"CVE-(\d{4})-(\d+)$", cve_id or "")
    if not m:
        return None
    year, num = m.groups()
    prefix = num[:-3] if len(num) > 3 else "0"
    return ("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/"
            f"cves/{year}/{prefix}xxx/{cve_id}.json")

def to_item(record, vendor, seen_at):
    """Extract every structured field worth keeping. Display stays
    selective; the ledger is the full record, minus exploit content
    itself (existence only) and credit names (types only)."""
    meta = record.get("cveMetadata", {})
    containers = record.get("containers", {})
    cna = containers.get("cna", {})
    adps = containers.get("adp", []) or []
    products = []
    for a in cna.get("affected", []) or []:
        p = a.get("product")
        if p and p not in products:
            products.append(p)
    refs, seen_ref = [], set()
    for pool in [cna] + list(adps):
        for r in pool.get("references", []) or []:
            url = r.get("url")
            if url and url not in seen_ref:
                seen_ref.add(url)
                refs.append({"url": url, "name": r.get("name"),
                             "tags": r.get("tags") or []})
    metrics = []
    for provider, pool in [(meta.get("assignerShortName"), cna)] + [
            ((a.get("providerMetadata") or {}).get("shortName"), a)
            for a in adps]:
        for m in pool.get("metrics", []) or []:
            metrics.append({"provider": provider, "metric": m})
    cwe_ids = []
    for pt in cna.get("problemTypes", []) or []:
        for d in pt.get("descriptions", []) or []:
            if d.get("cweId") and d["cweId"] not in cwe_ids:
                cwe_ids.append(d["cweId"])
    return {
        "cve_id": meta.get("cveId"),
        "state": meta.get("state"),
        "vendor_id": vendor["id"],
        "vendor": vendor["name"],
        "products": products[:8],
        "assigner": meta.get("assignerShortName"),
        "date_reserved": meta.get("dateReserved"),
        "date_published": meta.get("datePublished"),
        "date_updated": meta.get("dateUpdated"),
        "title": cna.get("title"),
        "descriptions": cna.get("descriptions") or [],
        "affected": cna.get("affected") or [],
        "adp_affected": [a.get("affected") for a in adps
                         if a.get("affected")],
        "problem_types": cna.get("problemTypes") or [],
        "cwe_ids": cwe_ids,
        "cvss": extract_cvss(containers),
        "metrics": metrics,
        "solutions": cna.get("solutions") or [],
        "workarounds": cna.get("workarounds") or [],
        "configurations": cna.get("configurations") or [],
        "impacts": cna.get("impacts") or [],
        "timeline": cna.get("timeline") or [],
        "exploits_present": bool(cna.get("exploits")),
        "credit_types": sorted({c.get("type") for c in
                                 cna.get("credits", []) or []
                                 if c.get("type")}),
        "kev": extract_kev(containers),
        "ssvc": extract_ssvc(containers),
        "references": refs,
        "source_url": record_url(meta.get("cveId")),
        "first_seen_at": seen_at,
        "last_seen_at": seen_at,
    }


def match_vendor(record, cna_map, alias_map):
    meta = record.get("cveMetadata", {})
    assigner = str(meta.get("assignerShortName") or "").lower()
    if assigner in cna_map:
        return cna_map[assigner]
    containers = record.get("containers", {})
    pools = [containers.get("cna", {})] + list(containers.get("adp", []))
    for pool in pools:
        for a in pool.get("affected", []) or []:
            v = alias_map.get(norm(a.get("vendor")))
            if v:
                return v
    return None


def fetch_record(url):
    for attempt in range(3):
        try:
            return url, http_json(url, timeout=20)
        except urllib.error.HTTPError as e:
            if e.code != 429 or attempt == 2:
                print(f"fetch failed {url}: {e}", file=sys.stderr)
                return url, None
            time.sleep(2 * (attempt + 1))
        except Exception as e:  # keep the run alive; report the miss
            print(f"fetch failed {url}: {e}", file=sys.stderr)
            return url, None


def fmt_jst(iso):
    if not iso:
        return "-"
    try:
        t = dt.datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        return (t + dt.timedelta(hours=9)).strftime("%m/%d %H:%M")
    except ValueError:
        return str(iso)[:16]


def render_index(ledger):
    rows = []
    for it in ledger["items"]:
        cvss = it.get("cvss") or {}
        score = cvss.get("score")
        sev = html.escape(str(cvss.get("severity") or ""))
        kev = '<span class="kev">KEV</span>' if it.get("kev") else ""
        products = html.escape(", ".join(it.get("products", [])[:3]) or "-")
        cwe = html.escape(", ".join(it.get("cwe_ids", [])) or "-")
        rows.append(
            "<tr>"
            f"<td class='cve'>{html.escape(it['cve_id'])}{kev}</td>"
            f"<td>{html.escape(it['vendor'])}</td>"
            f"<td>{products}</td><td>{cwe}</td>"
            f"<td class='num'>{score if score is not None else '-'} {sev}</td>"
            f"<td class='num'>{fmt_jst(it.get('date_published'))}</td>"
            f"<td class='num'>{fmt_jst(it.get('first_seen_at'))}</td>"
            "</tr>")
    updated = html.escape(str(ledger.get("updated_at") or "-"))
    return f"""<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ARGUS VULN WATCH — 脆弱性速報台帳（試作）</title>
<style>
body{{background:#10151d;color:#e8e4da;font-family:sans-serif;margin:0;padding:24px}}
h1{{font-family:serif;letter-spacing:.08em}} .meta{{color:#9aa3ad;font-size:14px}}
table{{border-collapse:collapse;width:100%;margin-top:16px;font-size:14px;table-layout:fixed}}
td{{overflow-wrap:anywhere}} footer{{color:#9aa3ad;font-size:12px;margin-top:24px}}
th,td{{border-bottom:1px solid #2a3342;padding:8px;text-align:left;vertical-align:top}}
.cve{{font-family:monospace;white-space:nowrap}} .num{{white-space:nowrap}}
.kev{{background:#8c2b2b;color:#fff;border-radius:3px;padding:1px 5px;margin-left:6px;font-size:11px}}
.wrap{{overflow-x:auto}}
</style></head><body>
<h1>ARGUS VULN WATCH</h1>
<p class="meta">主要ベンダー厳選・脆弱性速報台帳（最小構成の試作）／掲載 {ledger['count']} 件／台帳更新 {updated} (UTC)／時刻はJST表示／出典 CVEProject/cvelistV5</p>
<div class="wrap"><table><thead><tr><th>CVE</th><th>ベンダー</th><th>製品</th><th>CWE</th><th>CVSS</th><th>CVE公開</th><th>ARGUS検知</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div>
<footer>CVE data: Copyright &copy; The MITRE Corporation. CVE is a registered trademark of The MITRE Corporation. Used under the CVE Program Terms of Use, which grant a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright licence to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute CVE, provided MITRE's copyright designation and this licence are reproduced in any copy.</footer>
</body></html>
"""


def main():
    cna_map, alias_map = load_vendors()
    if os.path.exists(LEDGER_PATH):
        with open(LEDGER_PATH, encoding="utf-8") as f:
            ledger = json.load(f)
    else:
        ledger = {"version": 1, "updated_at": None,
                  "checkpoint_fetch_time": None, "count": 0, "items": []}
    items = {it["cve_id"]: it for it in ledger["items"]}
    before = json.dumps(ledger["items"], sort_keys=True, ensure_ascii=False)

    # deltaLog.json: rolling 30 days of change batches, newest first.
    # The compare API proved too heavy on this repository (HTTP 500),
    # so the delta log is the checkpoint source.
    if os.environ.get("BACKFILL_EXISTING") == "1":
        # Re-fetch every ledger record and re-extract with the current
        # field set, preserving first_seen_at. Used after schema growth.
        cna_map_b, alias_map_b = cna_map, alias_map
        urls = {it["cve_id"]: record_url(it["cve_id"])
                for it in ledger["items"]}
        seen_at = now_iso()
        done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            for url, record in ex.map(fetch_record, sorted(urls.values())):
                if not record:
                    continue
                vendor = match_vendor(record, cna_map_b, alias_map_b)
                if not vendor:
                    continue
                item = to_item(record, vendor, seen_at)
                old = items.get(item["cve_id"])
                if old:
                    item["first_seen_at"] = old["first_seen_at"]
                items[item["cve_id"]] = item
                done += 1
        ledger["items"] = sorted(
            items.values(),
            key=lambda x: (x.get("date_published") or "", x["cve_id"]),
            reverse=True)
        ledger["count"] = len(ledger["items"])
        ledger["updated_at"] = seen_at
        with open(LEDGER_PATH, "w", encoding="utf-8") as f:
            json.dump(ledger, f, ensure_ascii=False, indent=1)
            f.write("\n")
        with open(INDEX_PATH, "w", encoding="utf-8") as f:
            f.write(render_index(ledger))
        print(f"backfilled {done}/{len(urls)} items")
        return 0

    batches = http_json(DELTA_LOG, timeout=60)
    checkpoint = ledger.get("checkpoint_fetch_time")
    if checkpoint:
        window = [b for b in batches if b.get("fetchTime", "") > checkpoint]
    else:
        since = (dt.datetime.now(dt.timezone.utc)
                 - dt.timedelta(hours=LOOKBACK_HOURS)).strftime("%Y-%m-%dT%H:%M:%S")
        window = [b for b in batches if b.get("fetchTime", "") >= since]
    if not window:
        print("no new delta batches")
        return 0
    latest_fetch = max(b["fetchTime"] for b in window)
    urls = {}
    for batch in sorted(window, key=lambda b: b["fetchTime"]):
        for key in ("new", "updated"):
            for entry in batch.get(key, []) or []:
                link = entry.get("githubLink")
                if link:
                    urls[entry.get("cveId")] = link
    print(f"delta batches: {len(window)} changed CVE records: {len(urls)}")

    seen_at = now_iso()
    matched = 0
    failures = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        for url, record in ex.map(fetch_record, sorted(urls.values())):
            if not record:
                failures += 1
                continue
            vendor = match_vendor(record, cna_map, alias_map)
            if not vendor:
                continue
            item = to_item(record, vendor, seen_at)
            if not item["cve_id"]:
                continue
            old = items.get(item["cve_id"])
            if old:
                item["first_seen_at"] = old["first_seen_at"]
            items[item["cve_id"]] = item
            matched += 1
    print(f"matched vendor records: {matched}")

    ledger["items"] = sorted(
        items.values(),
        key=lambda x: (x.get("date_published") or "", x["cve_id"]),
        reverse=True)
    ledger["count"] = len(ledger["items"])
    after = json.dumps(ledger["items"], sort_keys=True, ensure_ascii=False)
    if after == before and os.path.exists(INDEX_PATH):
        print("no ledger change; nothing written")
        return 0
    ledger["updated_at"] = seen_at
    # Hold the checkpoint back when records could not be fetched, so
    # the next run retries the same window instead of losing them.
    if failures == 0:
        ledger["checkpoint_fetch_time"] = latest_fetch
    else:
        print(f"checkpoint held: {failures} fetch failures", file=sys.stderr)
    os.makedirs(os.path.dirname(LEDGER_PATH), exist_ok=True)
    with open(LEDGER_PATH, "w", encoding="utf-8") as f:
        json.dump(ledger, f, ensure_ascii=False, indent=1)
        f.write("\n")
    with open(INDEX_PATH, "w", encoding="utf-8") as f:
        f.write(render_index(ledger))
    print(f"ledger updated: {ledger['count']} items")
    return 0


if __name__ == "__main__":
    sys.exit(main())
