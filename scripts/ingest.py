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


CSS = """
body{background:#10151d;color:#e8e4da;font-family:sans-serif;margin:0;
padding:20px;line-height:1.6}
main{max-width:860px;margin:0 auto}
h1{font-family:serif;letter-spacing:.06em;font-size:26px;margin:0 0 4px}
h2{font-size:17px;border-bottom:1px solid #2a3342;padding-bottom:4px;
margin:28px 0 10px}
.meta{color:#9aa3ad;font-size:13px}
.card{display:block;border:1px solid #2a3342;border-radius:10px;
padding:12px 14px;margin:10px 0;color:inherit;text-decoration:none;
background:#151c26}
.card:hover{border-color:#4a5a70}
.cve{font-weight:bold;font-size:16px}
.badge{background:#8f1d22;color:#fff;border-radius:4px;padding:1px 6px;
font-size:12px;margin-left:8px;vertical-align:2px}
.prod{color:#cfd6df;margin:2px 0}
.sub{color:#9aa3ad;font-size:13px}
.crit{color:#ff7b72;font-weight:bold}.high{color:#ffa657;font-weight:bold}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{border-bottom:1px solid #2a3342;padding:6px 8px;text-align:left;
vertical-align:top;overflow-wrap:anywhere}
th{color:#9aa3ad;font-weight:normal;width:34%}
a{color:#7db3e8}
footer{color:#9aa3ad;font-size:12px;margin-top:32px}
.desc{white-space:pre-wrap}
"""

LICENCE = ("CVE data: Copyright &copy; The MITRE Corporation. CVE is a "
           "registered trademark of The MITRE Corporation. Used under the "
           "CVE Program Terms of Use, which grant a perpetual, worldwide, "
           "non-exclusive, no-charge, royalty-free, irrevocable copyright "
           "licence to reproduce, prepare derivative works of, publicly "
           "display, publicly perform, sublicense, and distribute CVE, "
           "provided MITRE's copyright designation and this licence are "
           "reproduced in any copy.")


def cvss_label(it):
    cvss = it.get("cvss") or {}
    if cvss.get("score") is None:
        return "CVSS -"
    cls = ("crit" if cvss["score"] >= 9 else
           "high" if cvss["score"] >= 7 else "")
    return (f"<span class='{cls}'>CVSS {cvss['score']} "
            f"{html.escape(str(cvss.get('severity') or ''))}</span>")


def render_index(ledger):
    cards = []
    for it in ledger["items"]:
        kev = "<span class='badge'>KEV</span>" if it.get("kev") else ""
        products = html.escape(", ".join(it.get("products", [])[:3]) or "-")
        cwe = html.escape(", ".join(it.get("cwe_ids", [])) or "-")
        cards.append(
            f"<a class='card' href='cve/{it['cve_id']}.html'>"
            f"<span class='cve'>{html.escape(it['cve_id'])}</span>{kev}"
            f"<div class='prod'>{html.escape(it.get('vendor') or '-')} / "
            f"{products}</div>"
            f"<div class='sub'>{cvss_label(it)} ・ {cwe} ・ "
            f"CVE公開 {fmt_jst(it.get('date_published'))} ・ "
            f"ARGUS検知 {fmt_jst(it.get('first_seen_at'))} (JST)</div></a>")
    return f"""<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ARGUS VULN WATCH — 脆弱性速報台帳（試作）</title>
<style>{CSS}</style></head><body><main>
<h1>ARGUS VULN WATCH</h1>
<p class="meta">主要ベンダー厳選・脆弱性速報台帳（試作）／掲載 {ledger['count']} 件／台帳更新 {html.escape(str(ledger.get('updated_at')))} (UTC)／出典 CVEProject/cvelistV5</p>
{''.join(cards)}
<footer>{LICENCE}</footer>
</main></body></html>
"""


def esc(v):
    return html.escape(str(v)) if v not in (None, "") else "-"


def version_label(v):
    ver = str(v.get("version") or "")
    if ver in ("unspecified", "0", "0.0", ""):
        ver = ""
    lt, lte = v.get("lessThan"), v.get("lessThanOrEqual")
    if ver and lt:
        label = f"{ver} 〜 {lt}未満"
    elif ver and lte:
        label = f"{ver} 〜 {lte}"
    elif lt:
        label = f"{lt}未満"
    elif lte:
        label = f"{lte}以下"
    else:
        label = ver or "-"
    status = v.get("status")
    if status and status != "affected":
        label += f"（{status}）"
    return html.escape(label)


def render_detail(it):
    kev = "<span class='badge'>KEV</span>" if it.get("kev") else ""
    rows = [
        ("ベンダー", esc(it.get("vendor"))),
        ("製品", esc(", ".join(it.get("products", [])))),
        ("CVSS", cvss_label(it) + (
            f"<br><span class='sub'>{esc((it.get('cvss') or {}).get('vector'))}</span>"
            if it.get("cvss") else "")),
        ("CWE", esc(", ".join(it.get("cwe_ids", [])))),
        ("採番CNA", esc(it.get("assigner"))),
        ("CVE公開", f"{fmt_jst(it.get('date_published'))} JST"
         f"（{esc(it.get('date_published'))}）"),
        ("CVE更新", f"{fmt_jst(it.get('date_updated'))} JST"),
        ("ARGUS検知", f"{fmt_jst(it.get('first_seen_at'))} JST"),
    ]
    if it.get("kev"):
        rows.append(("KEV追加日", esc(it["kev"].get("date_added"))))
    if it.get("ssvc"):
        opts = it["ssvc"].get("options") or {}
        rows.append(("SSVC（CISA判定）", esc(
            " / ".join(f"{k}: {v}" for k, v in opts.items()))))
    table = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows)

    if it.get("summary_ja"):
        summary_block = f"<p class='desc'>{esc(it['summary_ja'])}</p>"
    else:
        summary_block = "<p class='sub'>日本語要約は巡回で追加予定だよぉ。</p>"
    desc = ""
    for d in it.get("descriptions", []):
        desc += (f"<p class='desc'>{esc(d.get('value'))}</p>"
                 f"<p class='sub'>（{esc(d.get('lang'))}・CVEレコード原文）</p>")

    affected_rows = []
    seen_rows = set()
    for a in it.get("affected", []):
        vers_list = []
        for v in a.get("versions", []) or []:
            lab = version_label(v)
            if lab not in vers_list:
                vers_list.append(lab)
        vers = "<br>".join(vers_list) or "-"
        row = (f"<tr><td>{esc(a.get('vendor'))}</td>"
               f"<td>{esc(a.get('product'))}</td><td>{vers}</td></tr>")
        if row not in seen_rows:
            seen_rows.add(row)
            affected_rows.append(row)
    affected = ("<table><tr><th>ベンダー</th><th>製品</th>"
                "<th>バージョン</th></tr>"
                + "".join(affected_rows) + "</table>") if affected_rows else "<p>-</p>"

    def text_block(title, entries):
        if not entries:
            return ""
        body = "".join(f"<p class='desc'>{esc(e.get('value'))}</p>"
                       for e in entries)
        return f"<h2>{title}</h2>{body}"

    refs = "".join(
        f"<li><a href='{html.escape(r['url'], quote=True)}'>"
        f"{esc(r.get('name') or r['url'])}</a>"
        + (f" <span class='sub'>[{esc(', '.join(r.get('tags', [])))}]</span>"
           if r.get("tags") else "") + "</li>"
        for r in it.get("references", []))

    return f"""<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(it['cve_id'])} — ARGUS VULN WATCH</title>
<style>{CSS}</style></head><body><main>
<p class="sub"><a href="../index.html">← 一覧へ戻る</a></p>
<h1>{esc(it['cve_id'])}{kev}</h1>
<table>{table}</table>
<h2>日本語要約</h2>{summary_block}
<h2>説明（原文）</h2><details><summary>CVEレコード原文を開く</summary>{desc or '<p>-</p>'}</details>
<h2>影響範囲</h2>{affected}
{text_block('対策', it.get('solutions', []))}
{text_block('回避策', it.get('workarounds', []))}
<h2>参考リンク</h2><ul>{refs or '<li>-</li>'}</ul>
<p class="sub">原典: <a href="{html.escape(it.get('source_url') or '', quote=True)}">cvelistV5 レコード</a></p>
<footer>{LICENCE}</footer>
</main></body></html>
"""


def write_outputs(ledger):
    with open(LEDGER_PATH, "w", encoding="utf-8") as f:
        json.dump(ledger, f, ensure_ascii=False, indent=1)
        f.write(chr(10))
    with open(INDEX_PATH, "w", encoding="utf-8") as f:
        f.write(render_index(ledger))
    os.makedirs("cve", exist_ok=True)
    for it in ledger["items"]:
        with open(f"cve/{it['cve_id']}.html", "w", encoding="utf-8") as f:
            f.write(render_detail(it))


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
                    for k in ("summary_ja", "summary_source_hash",
                              "summary_at"):
                        if old.get(k):
                            item[k] = old[k]
                items[item["cve_id"]] = item
                done += 1
        ledger["items"] = sorted(
            items.values(),
            key=lambda x: (x.get("date_published") or "", x["cve_id"]),
            reverse=True)
        ledger["count"] = len(ledger["items"])
        ledger["updated_at"] = seen_at
        write_outputs(ledger)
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
                for k in ("summary_ja", "summary_source_hash",
                          "summary_at"):
                    if old.get(k):
                        item[k] = old[k]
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
    write_outputs(ledger)
    print(f"ledger updated: {ledger['count']} items")
    return 0


if __name__ == "__main__":
    sys.exit(main())
