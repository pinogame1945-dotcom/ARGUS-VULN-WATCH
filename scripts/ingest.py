#!/usr/bin/env python3
"""ARGUS-VULN-WATCH minimal ingest.

Polls CVEProject/cvelistV5 for changed CVE records since the last
checkpoint, keeps only records matching the vendor ledger
(vendors.json), accumulates them in data/ledger/ (32 shards by CVE number modulo 32,
meta.json holds checkpoint/count; the legacy single-file
data/ledger.json is read as fallback and no longer written) and
regenerates index.html. No AI in the path: extraction and rendering are mechanical.

Checkpoint rule: the checkpoint fetchTime stored in the ledger only advances
in a commit that also changes ledger items. Runs with no matching
change write nothing, so the workflow commits nothing; the next run
simply re-compares from the same checkpoint.
"""
import concurrent.futures
import datetime as dt
import html
import json
import re
import os
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER_PATH = os.path.join(ROOT, "data", "ledger.json")  # legacy, read-only
LEDGER_DIR = os.path.join(ROOT, "data", "ledger")
LEDGER_META_PATH = os.path.join(LEDGER_DIR, "meta.json")
SHARD_COUNT = 32
VENDORS_PATH = os.path.join(ROOT, "vendors.json")
INDEX_PATH = os.path.join(ROOT, "index.html")
DELTA_LOG = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
LOOKBACK_HOURS = float(os.environ.get("LOOKBACK_HOURS", "24"))


def shard_index(cve_id):
    m = re.match(r"CVE-\d{4}-(\d+)$", cve_id or "")
    return int(m.group(1)) % SHARD_COUNT if m else 0


def load_ledger():
    """台帳を読む。新形式（data/ledger/meta.json+00〜31.json）を優先し、
    無ければ旧data/ledger.jsonにフォールバックする。"""
    if os.path.exists(LEDGER_META_PATH):
        with open(LEDGER_META_PATH, encoding="utf-8") as f:
            meta = json.load(f)
        items = []
        for i in range(meta.get("shard_count", SHARD_COUNT)):
            with open(os.path.join(LEDGER_DIR, f"{i:02d}.json"),
                      encoding="utf-8") as f:
                items.extend(json.load(f).get("items", []))
        items.sort(key=lambda x: (x.get("date_published") or "",
                                  x.get("cve_id") or ""), reverse=True)
        ledger = dict(meta)
        ledger["items"] = items
        ledger["count"] = len(items)
        return ledger
    if os.path.exists(LEDGER_PATH):
        with open(LEDGER_PATH, encoding="utf-8") as f:
            return json.load(f)
    return {"version": 2, "updated_at": None,
            "checkpoint_fetch_time": None, "count": 0, "items": []}


def save_ledger(ledger):
    """台帳を32分割で書く。旧data/ledger.jsonは更新しない
    （数日の様子見後に削除予定。それまでは移行時点のsnapshotとして残る）。"""
    os.makedirs(LEDGER_DIR, exist_ok=True)
    shards = [[] for _ in range(SHARD_COUNT)]
    for it in ledger["items"]:
        shards[shard_index(it["cve_id"])].append(it)
    for i, shard_items in enumerate(shards):
        with open(os.path.join(LEDGER_DIR, f"{i:02d}.json"), "w",
                  encoding="utf-8") as f:
            json.dump({"shard": i, "count": len(shard_items),
                       "items": shard_items}, f,
                      ensure_ascii=False, separators=(",", ":"))
            f.write(chr(10))
    meta = {"version": 2, "format": "sharded-32",
            "shard_count": SHARD_COUNT,
            "count": len(ledger["items"]),
            "updated_at": ledger.get("updated_at"),
            "checkpoint_fetch_time": ledger.get("checkpoint_fetch_time")}
    with open(LEDGER_META_PATH, "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, separators=(",", ":"))
        f.write(chr(10))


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


def fmt_jst_year(iso):
    if not iso:
        return "-"
    try:
        t = dt.datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        return (t + dt.timedelta(hours=9)).strftime("%Y/%m/%d %H:%M")
    except ValueError:
        return str(iso)[:16]


def fmt_jst(iso):
    if not iso:
        return "-"
    try:
        t = dt.datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        return (t + dt.timedelta(hours=9)).strftime("%m/%d %H:%M")
    except ValueError:
        return str(iso)[:16]


CSS = """
/* ARGUS design fix 2026-12-26: mobile controls height/checkbox */
/* ARGUS design Phase 1: Carbon principles + ARGUS face (2026-12-26) */
:root{
--bg:#101418;--surface:#171d24;--surface2:#1d242e;--line:#2a333f;
--line-strong:#3d4957;--text:#e8ecf1;--muted:#9aa7b4;--faint:#6b7885;
--red:#d21f3c;--red-deep:#8f1226;--blue:#7db3e8;
--sans:"Hiragino Kaku Gothic ProN","Yu Gothic UI","Noto Sans JP",system-ui,sans-serif;
--serif:Georgia,"Hiragino Mincho ProN","Yu Mincho","Noto Serif JP",serif;
--mono:ui-monospace,"SF Mono",Consolas,"Noto Sans Mono",monospace}
*{box-sizing:border-box}
body{background:var(--bg);color:var(--text);font-family:var(--sans);
margin:0;padding:24px 20px 40px;line-height:1.65;font-size:14.5px;
font-variant-numeric:tabular-nums}
main{max-width:920px;margin:0 auto}
img{max-width:100%}
a{color:var(--blue)}
a:focus-visible,summary:focus-visible,input:focus-visible,select:focus-visible{
outline:2px solid var(--blue);outline-offset:2px}
.argusnav{display:flex;gap:4px 20px;flex-wrap:wrap;align-items:baseline;
border-bottom:3px double var(--line-strong);padding:0 0 12px;margin:0 0 24px;
font-size:14px}
.argusnav a{color:var(--muted);text-decoration:none;padding:4px 0}
.argusnav a:hover{color:var(--text)}
.argusnav a.logo{font-family:var(--serif);font-weight:600;font-size:24px;
letter-spacing:.14em;color:var(--text);margin-right:12px}
.argusnav a.on{color:var(--text);font-weight:700;
border-bottom:2px solid var(--red);padding-bottom:2px}
h1{font-size:26px;line-height:1.35;letter-spacing:.02em;margin:0 0 8px;
overflow-wrap:anywhere}
h2{font-size:17px;letter-spacing:.04em;border-bottom:1px solid var(--line-strong);
padding-bottom:8px;margin:32px 0 0}
.meta{color:var(--muted);font-size:12.5px;line-height:1.8}
.controls{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0;align-items:stretch}
.controls input[type=search]{flex:1 1 220px;min-width:0}
.controls input[type=search],.controls select{background:var(--surface);color:var(--text);
border:1px solid var(--line-strong);border-radius:0;padding:10px 12px;
font:inherit;font-size:14px;height:48px;min-height:48px}
.controls input::placeholder{color:var(--faint)}
.kevonly{display:flex;align-items:center;gap:6px;font-size:14px;
min-height:44px;padding:0 4px;cursor:pointer;flex:0 0 auto;white-space:nowrap}
.kevonly input[type=checkbox]{width:18px;height:18px;min-height:0;padding:0;
margin:0;flex:0 0 auto;accent-color:var(--red-deep)}
.tier{margin:0}
.tier>summary{cursor:pointer;font-size:17px;font-weight:700;letter-spacing:.04em;
border-bottom:1px solid var(--line-strong);padding:24px 0 8px;min-height:44px}
section.tier>h2{margin-top:32px}
.count{color:var(--muted);font-size:12.5px;font-weight:400;margin-left:8px}
.cards{display:grid;grid-template-columns:1fr;gap:1px;background:var(--line);
border:1px solid var(--line);border-top:0}
.card{display:block;background:var(--surface);padding:12px 16px;margin:0;
color:inherit;text-decoration:none;border-radius:0}
.card:hover{background:var(--surface2);box-shadow:inset 3px 0 0 var(--red)}
.cve{font-family:var(--mono);font-weight:700;font-size:15.5px;letter-spacing:.01em}
.badge{display:inline-block;background:#8f1d22;color:#fff;border-radius:0;
padding:2px 8px;font-size:11px;font-weight:700;letter-spacing:.08em;
margin-left:8px;vertical-align:2px;line-height:1.6}
.badge.exc{background:#5b4a8a}.badge.deep{background:#1f6f5b}
.badge.mcss{background:#8f1d22}.badge.mcss2{background:#7a4a12}
.badge.hit{background:#14532d}
.prod{color:#cfd6df;margin:4px 0 2px;overflow-wrap:anywhere}
.sub{color:var(--muted);font-size:12.5px;line-height:1.8;overflow-wrap:anywhere}
.crit{color:#ff7b72;font-weight:700}.high{color:#ffa657;font-weight:700}
.epss-hi{color:#ff7b72;font-weight:700}.epss-mid{color:#ffa657;font-weight:700}
.epss-low{color:#e3b341;font-weight:700}
table{border-collapse:collapse;width:100%;font-size:14px;margin:8px 0}
th,td{border-bottom:1px solid var(--line);padding:10px 12px;text-align:left;
vertical-align:top;overflow-wrap:anywhere;line-height:1.75}
th{color:var(--muted);font-weight:600;font-size:12.5px;letter-spacing:.08em;
background:var(--surface);width:8.5em}
details{margin:0}
details>summary{cursor:pointer;min-height:44px;padding:10px 0}
.desc{white-space:pre-wrap;line-height:1.9;overflow-wrap:anywhere}
.deepdive{border:1px solid var(--line);border-left:3px solid #1f6f5b;
border-radius:0;padding:8px 20px 16px;margin:24px 0;background:var(--surface)}
.deepdive h3{font-size:16px;margin:24px 0 8px;padding-bottom:6px;
border-bottom:1px solid var(--line)}
.deepdive h4{font-size:14.5px;margin:18px 0 6px;color:#cfd6df}
.deepdive p{line-height:1.9;margin:8px 0;overflow-wrap:anywhere}
.deepdive ul{line-height:1.9;margin:8px 0;padding-left:22px}
.deepdive li{margin:4px 0;overflow-wrap:anywhere}
.deepdive table{margin:10px 0}
ul{line-height:1.85;overflow-wrap:anywhere}
footer{color:var(--faint);font-size:11.5px;line-height:1.8;margin-top:40px;
border-top:1px solid var(--line);padding-top:16px}
/* ARGUS design fix 2026-12-26: about toggle is not a form control */
.about{margin:6px 0 14px}
.about>summary{cursor:pointer;list-style:none;display:inline-flex;align-items:center;gap:6px;min-height:36px;padding:6px 2px;border:0;background:none;color:var(--muted);font-size:13px;font-weight:600;letter-spacing:.04em;text-decoration:underline dotted;text-underline-offset:4px}
.about>summary:hover{color:var(--text)}
.about>summary::-webkit-details-marker{display:none}
.about>summary::after{content:"＋";color:var(--muted);font-weight:400;text-decoration:none}
.about[open]>summary::after{content:"−"}
.about .meta{margin:8px 0 8px 2px;padding-left:12px;border-left:2px solid var(--line-strong,#3d4957);line-height:1.8}
@media(max-width:640px){
body{padding:16px 12px 32px}
.argusnav{gap:2px 14px;font-size:13.5px;margin-bottom:20px}
.argusnav a.logo{font-size:21px;width:100%}
h1{font-size:22px}
h2,.tier>summary{font-size:16px}
.controls{flex-direction:column;align-items:stretch}
.controls input[type=search],.controls select{flex:0 0 auto;width:100%;height:48px}
.kevonly{align-self:flex-start;min-height:36px}
.card{padding:12px}
table{font-size:13px}
th{width:6.5em;padding:9px 8px}
td{padding:9px 8px}
.deepdive{padding:4px 14px 12px}
.badge{margin-left:6px}
}
"""

def _nav(active):
    def cls(name):
        return " class='on'" if name == active else ""
    return ("<nav class='argusnav'><a class='logo' "
            "href='https://argus-jp.com/'>ARGUS</a>"
            f"<a{cls('top')} href='https://argus-jp.com/index.html'>"
            "ランサムウェア動向</a>"
            f"<a{cls('vuln')} href='https://argus-jp.com/vuln/'>脆弱性情報</a>"
            f"<a{cls('mcss')} href='https://argus-jp.com/vuln/mcss.html'>"
            "MCSS WATCH</a>"
            f"<a{cls('news')} href='https://argus-jp.com/news.html'>"
            "セキュリティニュース</a>"
            f"<a{cls('feature')} href='https://argus-jp.com/feature.html'>"
            "特集</a></nav>")


NAV = _nav("vuln")
NAV_MCSS = _nav("mcss")
ADSENSE_HEAD = '<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-3943883617105663" crossorigin="anonymous"></script>'

LICENCE = ("CVE data: Copyright &copy; The MITRE Corporation. CVE is a "
           "registered trademark of The MITRE Corporation. Used under the "
           "CVE Program Terms of Use, which grant a perpetual, worldwide, "
           "non-exclusive, no-charge, royalty-free, irrevocable copyright "
           "licence to reproduce, prepare derivative works of, publicly "
           "display, publicly perform, sublicense, and distribute CVE, "
           "provided MITRE's copyright designation and this licence are "
           "reproduced in any copy. "
           '<a href="/privacy.html">プライバシーポリシー</a>')


SEV_JA = {"CRITICAL": "緊急", "HIGH": "高", "MEDIUM": "中",
          "LOW": "低", "NONE": "なし"}
SSVC_JA = {
    "Exploitation": ("悪用状況", {"none": "悪用なし", "poc": "PoC公開",
                                  "active": "悪用中"}),
    "Automatable": ("自動化可能", {"yes": "はい", "no": "いいえ"}),
    "Technical Impact": ("技術的影響", {"partial": "部分的", "total": "全面的"}),
    "Mission & Well-being Impact": ("任務・安全への影響", {}),
    "Safety Impact": ("安全への影響", {}),
}


def ssvc_ja(opts):
    parts = []
    for k, v in opts.items():
        label, values = SSVC_JA.get(k, (k, {}))
        parts.append(f"{label}：{values.get(str(v).lower(), v)}")
    return "\n".join(parts)


def cvss_label(it):
    cvss = it.get("cvss") or {}
    if cvss.get("score") is None:
        return "CVSS -"
    cls = ("crit" if cvss["score"] >= 9 else
           "high" if cvss["score"] >= 7 else "")
    sev = SEV_JA.get(cvss.get("severity"), cvss.get("severity") or "")
    return (f"<span class='{cls}'>CVSS {cvss['score']} "
            f"{html.escape(str(sev))}</span>")


CWE_JA = {
    "CWE-22": "パストラバーサル", "CWE-26": "パストラバーサル",
    "CWE-41": "パスの不適切な制限", "CWE-125": "境界外読み取り",
    "CWE-190": "整数オーバーフロー", "CWE-290": "認証回避",
    "CWE-346": "オリジン検証エラー", "CWE-502": "信頼できないデータのデシリアライゼーション",
    "CWE-798": "ハードコードされた認証情報", "CWE-918": "SSRF（サーバーサイドリクエストフォージェリ）",
    "CWE-1390": "弱い認証",
}
CWE_JA.update({
    "CWE-20": "入力検証の不備", "CWE-78": "OSコマンドインジェクション",
    "CWE-79": "クロスサイトスクリプティング（XSS）", "CWE-89": "SQLインジェクション",
    "CWE-94": "コードインジェクション", "CWE-119": "メモリバッファ操作の不備",
    "CWE-120": "バッファオーバーフロー", "CWE-121": "スタックベースのバッファオーバーフロー",
    "CWE-122": "ヒープベースのバッファオーバーフロー", "CWE-191": "整数アンダーフロー",
    "CWE-200": "情報漏えい", "CWE-269": "不適切な権限管理",
    "CWE-284": "不適切なアクセス制御", "CWE-287": "不適切な認証",
    "CWE-306": "認証の欠落", "CWE-311": "機密データの暗号化欠落",
    "CWE-319": "平文による機密情報の送信", "CWE-352": "クロスサイトリクエストフォージェリ（CSRF）",
    "CWE-362": "競合状態", "CWE-400": "リソース枯渇",
    "CWE-415": "二重解放", "CWE-416": "解放済みメモリの使用（Use After Free）",
    "CWE-434": "危険なファイルアップロード", "CWE-476": "NULLポインタ参照",
    "CWE-522": "認証情報の不十分な保護", "CWE-611": "XML外部実体参照（XXE）",
    "CWE-617": "到達可能なアサーション", "CWE-732": "不適切な権限設定",
    "CWE-787": "境界外書き込み", "CWE-843": "型の混同",
    "CWE-862": "認可の欠落", "CWE-863": "不正確な認可",
    "CWE-918": "SSRF（サーバーサイドリクエストフォージェリ）",
})


# Fallback phrase dictionary for records without CWE (Apple/Ivanti etc.).
# Order matters: specific impact phrases first.
PHRASES = [
    (r"arbitrary code execution|remote code execution", "任意コード実行につながるおそれ"),
    (r"privilege escalation|elevat\w+ privilege", "権限昇格につながるおそれ"),
    (r"authentication bypass|bypass\w* authentication", "認証回避につながるおそれ"),
    (r"out-of-bounds (read|write)", "境界外アクセス"),
    (r"information disclosure|disclos\w+ (sensitive )?information", "情報漏えいにつながるおそれ"),
    (r"denial of service|unexpected app termination|crash", "サービス停止・異常終了につながるおそれ"),
    (r"sql injection", "SQLインジェクション"),
    (r"cross-site scripting|\bxss\b", "クロスサイトスクリプティング（XSS）"),
    (r"buffer overflow", "バッファオーバーフロー"),
    (r"improper (input )?validation", "入力検証の不備"),
    (r"hard-?coded (credential|password)", "ハードコードされた認証情報"),
    (r"certificate validation", "証明書検証の不備"),
    (r"authorization bypass", "認可回避"),
    (r"external xml entity|\bxxe\b", "XML外部実体参照（XXE）"),
    (r"memory corruption", "メモリ破壊"),
    (r"incorrect file permissions", "ファイル権限の設定不備"),
    (r"escalate (their|his|her) privileges|execute arbitrary code", "権限昇格・任意コード実行につながるおそれ"),
]
AV = {"N": "ネットワーク経由", "A": "隣接ネットワーク経由", "L": "ローカルアクセス", "P": "物理アクセス"}
AC = {"L": "攻撃条件は容易", "H": "攻撃条件は複雑"}
PR = {"N": "認証不要", "L": "低権限の認証が必要", "H": "高権限の認証が必要"}
UI = {"N": "利用者操作不要", "R": "利用者操作が必要"}
IMP = {"H": "高い", "L": "低い", "N": "なし"}
SEV = {"CRITICAL": "緊急", "HIGH": "高", "MEDIUM": "中", "LOW": "低", "NONE": "なし"}

def cvss_facts(cvss):
    """Vector as short labelled lines, not a sentence."""
    if not cvss or not cvss.get("vector"):
        return ""
    parts = dict(p.split(":", 1) for p in cvss["vector"].split("/")[1:]
                 if ":" in p)
    lines = []
    av = {"N": "ネットワーク", "A": "隣接ネットワーク",
          "L": "ローカル", "P": "物理"}.get(parts.get("AV"))
    if av:
        lines.append(f"攻撃経路：{av}")
    ac = {"L": "容易", "H": "複雑"}.get(parts.get("AC"))
    if ac:
        lines.append(f"攻撃条件：{ac}")
    pr = {"N": "不要", "L": "低権限", "H": "高権限"}.get(parts.get("PR"))
    if pr:
        lines.append(f"認証：{pr}")
    ui = {"N": "不要", "R": "必要"}.get(parts.get("UI"))
    if ui:
        lines.append(f"利用者操作：{ui}")
    imp = []
    for key, label in (("C", "機密性"), ("I", "完全性"), ("A", "可用性")):
        v = {"H": "高", "L": "低", "N": "なし"}.get(parts.get(key))
        if v:
            imp.append(f"{label} {v}")
    if imp:
        lines.append("影響：" + " ／ ".join(imp))
    return "<br>".join(lines)


def cvss_sentence(cvss):
    if not cvss or not cvss.get("vector"):
        return "CVSS評価は未付与"
    parts = dict(p.split(":", 1) for p in cvss["vector"].split("/")[1:] if ":" in p)
    bits = [AV.get(parts.get("AV"), ""), AC.get(parts.get("AC"), ""),
            PR.get(parts.get("PR"), ""), UI.get(parts.get("UI"), "")]
    bits = [b for b in bits if b]
    impacts = []
    for key, label in (("C", "機密性"), ("I", "完全性"), ("A", "可用性")):
        if parts.get(key) in ("H", "L"):
            impacts.append(f"{label}への影響は{IMP[parts[key]]}")
    s = "・".join(bits)
    if impacts:
        s += "で、" + "、".join(impacts)
    return f"{s}。CVSS {cvss['score']}（{SEV.get(cvss.get('severity'), cvss.get('severity') or '')}）"

def version_phrase(item):
    ranges = []
    for a in item.get("affected") or []:
        for v in a.get("versions") or []:
            if v.get("status") != "affected":
                continue
            lo, lt, lte = v.get("version"), v.get("lessThan"), v.get("lessThanOrEqual")
            if lt and lo not in (None, "0", "unspecified", "-") and lo != lt:
                ranges.append(f"{lo}〜{lt}未満")
            elif lt:
                ranges.append(f"{lt}未満")
            elif lte and lo:
                ranges.append(f"{lo}〜{lte}")
            elif lo not in (None, "unspecified", "-"):
                ranges.append(str(lo))
    ranges = list(dict.fromkeys(ranges))
    if not ranges:
        return ""
    shown = "、".join(ranges[:3]) + ("など" if len(ranges) > 3 else "")
    return f"影響バージョンは{shown}"

def type_phrase(item):
    cwes = item.get("cwe_ids") or []
    named = [f"{CWE_JA[c]}（{c}）" if c in CWE_JA else c for c in cwes]
    if named:
        return "、".join(named) + "の脆弱性", "cwe"
    text = " ".join(d.get("value", "") for d in item.get("descriptions") or []).lower()
    for pat, ja in PHRASES:
        if re.search(pat, text):
            return ja, "phrase"
    return "詳細は原文参照", "none"

def sanitize_summary_ja(text):
    """要約文から可変情報（KEV掲載有無・SSVC判定）の記述を除去する。

    KEV掲載や悪用判定は後から変わるため、生成時点の要約文に残ると
    陳腐化して構造化欄と矛盾する（2026-12-25に3件で発生）。
    可変情報は構造化されたKEV欄・SSVC欄だけに表示し、要約文には
    含めない。巡回要約に混入した場合の表示側ガード。
    """
    if not text:
        return text
    s = text
    s = re.sub(r"(?:CISA\s*)?KEV掲載済みで、CISA判定は悪用中。", "", s)
    s = re.sub(r"(?:CISA\s*)?KEVに掲載されています。", "", s)
    s = re.sub(r"(?:CISA\s*)?KEV掲載済み。", "", s)
    s = re.sub(r"、CISA判定では悪用中（SSVC Exploitation=active）ですが"
               r"KEV掲載はありません。", "です。", s)
    s = re.sub(r"、KEV掲載はなく、", "で、", s)
    s = re.sub(r"KEV掲載はなく、", "", s)
    s = re.sub(r"で、(?:CISA\s*)?KEV掲載はありません。", "です。", s)
    s = re.sub(r"で(?:CISA\s*)?KEV掲載はありません。", "です。", s)
    s = re.sub(r"、(?:CISA\s*)?KEV掲載はありません。", "です。", s)
    s = re.sub(r"で、(?:CISA\s*)?KEV掲載済みです。", "です。", s)
    s = re.sub(r"、(?:CISA\s*)?KEV掲載済みです。", "です。", s)
    s = re.sub(r"で(?:CISA\s*)?KEV掲載済みです。", "です。", s)
    s = re.sub(r"されており、(?:CISA\s*)?KEVには未掲載です。",
               "されています。", s)
    s = re.sub(r"で、(?:CISA\s*)?KEVには未掲載です。", "です。", s)
    s = re.sub(r"、(?:CISA\s*)?KEVには未掲載です。", "。", s)
    s = re.sub(r"であり、(?:CISA\s*)?KEVに[^。]*?掲載済みです。",
               "あります。", s)
    s = re.sub(r"あり、(?:CISA\s*)?KEVに[^。]*?掲載済みです。",
               "あります。", s)
    s = re.sub(r"、(?:CISA\s*)?KEVに[^。]*?掲載済みです。", "。", s)
    s = s.replace("ですです。", "です。").replace("でです。", "です。")
    s = re.sub(r"。{2,}", "。", s)
    return s


def template_summary_ja(item):
    products = item.get("products") or [item.get("vendor", "")]
    prod = "、".join(products[:3]) + ("など" if len(products) > 3 else "")
    typ, src = type_phrase(item)
    vendor = item.get("vendor", "")
    head = prod if prod.startswith(vendor) else f"{vendor} {prod}"
    sentences = [f"{head}における{typ}。"]
    vp = version_phrase(item)
    if vp:
        sentences.append(vp + "。")
    sentences.append(cvss_sentence(item.get("cvss")) + "。")
    # KEV掲載有無・SSVC判定などの可変情報は要約文に含めない。
    # 構造化されたKEV欄・SSVC欄だけに表示する（陳腐化防止）。
    return "".join(sentences)


def is_exploited(it):
    ssvc = (it.get("ssvc") or {}).get("options") or {}
    return bool(it.get("kev")) or ssvc.get("Exploitation") == "active"


def is_wp_plugin(it):
    if it.get("vendor") != "WordPress":
        return False
    core = any(str(p).strip().lower() == "wordpress"
               for p in it.get("products", []))
    return not core



def epss_class(score):
    # EPSSは大半が1%未満。1%以上で色を付け、10%以上を強く示す。
    if score is None:
        return ""
    if score >= 0.10:
        return "epss-hi"
    if score >= 0.01:
        return "epss-mid"
    return "epss-low" if score >= 0.005 else ""


def epss_label(it):
    e = it.get("epss") or {}
    if e.get("score") is None:
        return ""
    cls = epss_class(e["score"])
    return f"<span class='{cls}'>EPSS {e['score'] * 100:.1f}%</span>"


def update_epss(items):
    """FIRST公式APIからEPSS（悪用確率）を補完する。1日1回だけ問い合わせる。"""
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    targets = [it for it in items.values()
               if it.get("epss_checked") != today]
    if not targets:
        return False
    changed = False
    for i in range(0, len(targets), 100):
        chunk = targets[i:i + 100]
        ids = ",".join(it["cve_id"] for it in chunk)
        try:
            req = urllib.request.Request(
                f"https://api.first.org/data/v1/epss?cve={ids}",
                headers={"Accept": "application/json",
                         "User-Agent": "ARGUS-VULN-WATCH"})
            with urllib.request.urlopen(req, timeout=60) as r:
                data = json.loads(r.read().decode("utf-8"))
        except Exception as e:
            print(f"EPSS取得失敗: {e}", file=sys.stderr)
            return changed
        got = {d["cve"]: d for d in data.get("data", [])}
        for it in chunk:
            it["epss_checked"] = today
            d = got.get(it["cve_id"])
            if d:
                it["epss"] = {"score": float(d["epss"]),
                              "percentile": float(d["percentile"]),
                              "date": d["date"]}
            changed = True
    print(f"EPSS updated: {len(targets)} items")
    return changed


def tier_of(it):
    """Display tier. Ledger keeps everything; only display is tiered.
    Unscored items sit in 判定待ち and promote automatically when a
    later record update adds a score."""
    if is_wp_plugin(it) and not is_exploited(it):
        return "wp"
    score = (it.get("cvss") or {}).get("score")
    if it.get("vendor_id") == "linux" and not is_exploited(it):
        # Kernel CVE volume is bulk/unscored: dedicated lane, and only
        # CVSS >= 7.0 is listed; the rest stays ledger-only and promotes
        # automatically when a score or exploitation flag arrives.
        return "kernel" if (score is not None and score >= 7.0) else "ledger"
    if is_exploited(it) or (score is not None and score >= 9.0):
        return "alert"
    if score is None:
        return "pending"
    if score >= 8.0:
        return "watch"
    if score >= 7.0:
        return "normal"
    return "ledger"


def card_html(it):
    kev = "<span class='badge'>KEV</span>" if it.get("kev") else ""
    if it.get("exception_lane"):
        kev += "<span class='badge exc'>例外レーン</span>"
    if it["cve_id"] in DEEP_DIVE:
        kev += "<span class='badge deep'>深掘り</span>"
    kev += mcss_badge(it)
    products = html.escape(", ".join(it.get("products", [])[:3]) or "-")
    cwe = html.escape(", ".join(it.get("cwe_ids", [])) or "-")
    score = (it.get("cvss") or {}).get("score")
    search = html.escape(
        f"{it['cve_id']} {it.get('vendor') or ''} "
        f"{' '.join(it.get('products', []))} "
        f"{' '.join(it.get('cwe_ids', []))}".lower(), quote=True)
    return (
        f"<a class='card' href='cve/{it['cve_id']}.html' "
        f"data-search=\"{search}\" "
        f"data-vendor=\"{html.escape(it.get('vendor') or '', quote=True)}\" "
        f"data-score=\"{score if score is not None else -1}\" "
        f"data-published=\"{html.escape(it.get('date_published') or '', quote=True)}\" "
        f"data-detected=\"{html.escape(it.get('first_seen_at') or '', quote=True)}\" "
        f"data-kev=\"{1 if it.get('kev') else 0}\" "
        f"data-mcss=\"{1 if it['cve_id'] in MCSS_BADGES or it['cve_id'] in MCSS_V2_BADGES else 0}\" "
        f"data-mcss-v1=\"{1 if it['cve_id'] in MCSS_BADGES else 0}\" "
        f"data-mcss-v2=\"{1 if it['cve_id'] in MCSS_V2_BADGES else 0}\" "
        f"data-epss=\"{(it.get('epss') or {}).get('score') or 0}\">"
        f"<span class='cve'>{html.escape(it['cve_id'])}</span>{kev}"
        f"<div class='prod'>{html.escape(it.get('vendor') or '-')} / "
        f"{products}</div>"
        f"<div class='sub'>{cvss_label(it)}"
        f"{' ・ ' + epss_label(it) if epss_label(it) else ''} ・ {cwe} ・ "
        f"CVE公開 {fmt_jst(it.get('date_published'))} ・ "
        f"ARGUS検知 {fmt_jst(it.get('first_seen_at'))} (JST)</div></a>")


INDEX_SCRIPT = r"""
const q=document.getElementById('q'),vendor=document.getElementById('vendor'),
sort=document.getElementById('sort'),kev=document.getElementById('kev'),
hit=document.getElementById('hit');
function mcssRank(c){
  if(sort.value==='mcssBoth')
    return (+c.dataset.mcssV1||0)+(+c.dataset.mcssV2||0);
  if(sort.value==='mcssV1')return +c.dataset.mcssV1||0;
  if(sort.value==='mcssV2')return +c.dataset.mcssV2||0;
  return 0;
}
function apply(){
  const words=q.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const active=words.length||vendor.value||kev.checked;
  let shown=0;
  document.querySelectorAll('.tier').forEach(sec=>{
    const cards=[...sec.querySelectorAll('.card')];
    cards.sort((a,b)=>{
      if(sort.value.startsWith('mcss')){
        const d=mcssRank(b)-mcssRank(a);
        if(d)return d;
        return (b.dataset.published||'').localeCompare(a.dataset.published||'');
      }
      if(sort.value==='score'||sort.value==='epss')return b.dataset[sort.value]-a.dataset[sort.value];
      return (b.dataset[sort.value]||'').localeCompare(a.dataset[sort.value]||'');
    });
    const box=sec.querySelector('.cards');
    let secShown=0;
    cards.forEach(c=>{
      const ok=words.every(w=>c.dataset.search.includes(w))
        &&(!vendor.value||c.dataset.vendor===vendor.value)
        &&(!kev.checked||c.dataset.kev==='1');
      c.style.display=ok?'':'none';
      if(ok){secShown++;shown++;}
      box.appendChild(c);
    });
    sec.style.display=secShown?'':'none';
    const cnt=sec.querySelector('.count');
    if(cnt)cnt.textContent=active
      ?'（'+secShown+' / '+cnt.dataset.total+'件）'
      :'（'+cnt.dataset.total+'件）';
    if(sec.tagName==='DETAILS'&&active&&secShown)sec.open=true;
  });
  hit.textContent=active?shown+'件が一致':'';
}
[q,vendor,sort,kev].forEach(el=>el.addEventListener('input',apply));
apply();
"""


def render_index(ledger):
    tiers = {"alert": [], "watch": [], "normal": [],
             "pending": [], "wp": [], "kernel": [], "ledger": []}
    for it in ledger["items"]:
        tiers[tier_of(it)].append(it)

    def section(title, items, open_=False):
        if not items:
            return ""
        cards = "".join(card_html(it) for it in items)
        if open_:
            return (f"<section class='tier'><h2>{title}"
                    f"<span class='count' data-total='{len(items)}'>"
                    f"（{len(items)}件）</span></h2>"
                    f"<div class='cards'>{cards}</div></section>")
        return (f"<details class='tier'><summary>{title}"
                f"<span class='count' data-total='{len(items)}'>"
                f"（{len(items)}件）</span></summary>"
                f"<div class='cards'>{cards}</div></details>")

    vendor_names = sorted({it.get("vendor") for it in ledger["items"]
                           if it.get("vendor")})
    vendor_options = "".join(
        f'<option value="{html.escape(v, quote=True)}">'
        f'{html.escape(v)}</option>' for v in vendor_names)
    body = (
        section("警戒 — CVSS 9.0以上・悪用中", tiers["alert"], open_=True)
        + section("注目 — CVSS 8.0〜8.9", tiers["watch"])
        + section("通常 — CVSS 7.0〜7.9", tiers["normal"])
        + section("判定待ち — CVSS未採点", tiers["pending"])
        + section("WordPressプラグイン・テーマ", tiers["wp"])
        + section("Linuxカーネル — CVSS 7.0以上", tiers["kernel"]))
    return f"""<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>脆弱性情報 — ARGUS</title>
<link rel="stylesheet" href="style.css">{ADSENSE_HEAD}</head><body><main>{NAV}
<h1>脆弱性速報台帳</h1>
<p class="meta">台帳 {ledger['count']} 件／台帳更新 {html.escape(str(ledger.get('updated_at')))} (UTC)／出典 CVEProject/cvelistV5</p>
<details class="about"><summary>この台帳について</summary>
<p class="meta">主要ベンダー厳選・脆弱性速報台帳／台帳 {ledger['count']} 件／表示は警戒・注目・通常の階層制（台帳のみ {len(tiers['ledger'])} 件。LinuxカーネルはCVSS 7.0以上のみ表示）／台帳更新 {html.escape(str(ledger.get('updated_at')))} (UTC)／出典 CVEProject/cvelistV5</p>
<p class="meta">MCSS V1＝CVSSを補完する独自判定／MCSS V2＝CVSSに依存しない独自判定。両方に該当する場合は両方のバッジを表示します。MCSS該当と判定した後にKEV登録された脆弱性には🎯を表示します（的中🎯 {len(MCSS_HITS)} 件）。</p>
</details>
<div class="controls">
<input id="q" type="search" placeholder="CVE番号・ベンダー・製品・CWEで検索">
<select id="vendor"><option value="">全ベンダー</option>{vendor_options}</select>
<select id="sort">
<option value="published">CVE公開が新しい順</option>
<option value="detected">ARGUS検知が新しい順</option>
<option value="score">CVSSが高い順</option><option value="epss">EPSSが高い順</option>
<option value="mcssBoth">MCSS両方該当が先</option>
<option value="mcssV1">MCSS V1該当が先</option>
<option value="mcssV2">MCSS V2該当が先</option>
</select>
<label class="kevonly"><input id="kev" type="checkbox"> KEVのみ</label>
<span id="hit" class="meta"></span>
</div>
{body}
<footer>{LICENCE}</footer>
<script>
{INDEX_SCRIPT}</script>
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


def load_cwe_master():
    import os
    for path in ("cwe-ja.json",
                 os.path.join(os.path.dirname(__file__), "..", "cwe-ja.json")):
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f).get("entries", {})
        except (OSError, ValueError):
            continue
    return {}


CWE_MASTER = load_cwe_master()


def load_deep_dive():
    """KEV深掘り（検証済み原稿のHTML）。壊れていたら生成を止める
    （空で上書き公開しないため）。"""
    path = os.path.join(ROOT, "data", "deep_dive.json")
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return json.load(f).get("items", {})


DEEP_DIVE = load_deep_dive()


def load_mcss_badges(filename="mcss_badges.json"):
    """MCSS該当の判定結果（該当CVE番号の集合）。

    判定は非公開側で計算され、該当有無のみが data/ 配下の結果JSONで
    連携される（v1: mcss_badges.json、v2: mcss_v2_badges.json）。
    ここでは表示だけを行い、判定ロジックは持たない。
    ファイルが無ければ表示なし（従来動作）。壊れていれば生成を止める
    （誤った表示で上書き公開しないため）。"""
    path = os.path.join(ROOT, "data", filename)
    if not os.path.exists(path):
        return set()
    with open(path, encoding="utf-8") as f:
        return set(json.load(f).get("items", {}))


MCSS_BADGES = load_mcss_badges()
MCSS_V2_BADGES = load_mcss_badges("mcss_v2_badges.json")


def load_mcss_hits():
    """MCSS的中の結果（MCSS該当の判定後にKEV登録されたCVE）。

    的中の判定は非公開側で行われ、結果のみが data/mcss_hits.json で
    連携される（{CVE番号: {"v1"/"v2": {judged_on, kev_on,
    days_before}}}）。ここでは表示だけを行う。
    ファイルが無ければ表示なし。壊れていれば生成を止める。"""
    path = os.path.join(ROOT, "data", "mcss_hits.json")
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return json.load(f).get("items", {})


MCSS_HITS = load_mcss_hits()


def mcss_hit(it, model):
    return (MCSS_HITS.get(it["cve_id"]) or {}).get(model)


def mcss_badge(it):
    # 的中したモデルは🎯をそのモデルのバッジ直後に置く。
    # 現在のバッジ集合から外れていても、的中は過去の事実として
    # バッジと🎯を表示し続ける。
    out = ""
    for model, badges, cls, label in (
            ("v1", MCSS_BADGES, "mcss", "MCSS V1"),
            ("v2", MCSS_V2_BADGES, "mcss2", "MCSS V2")):
        hit = mcss_hit(it, model)
        if it["cve_id"] in badges or hit:
            out += f"<span class='badge {cls}'>{label}</span>"
        if hit:
            title = (f"{label}的中：KEV登録より{hit.get('days_before')}日前"
                     f"に警戒（判定 {hit.get('judged_on')}／"
                     f"KEV登録 {hit.get('kev_on')}）")
            out += (f"<span class='badge hit' "
                    f"title='{html.escape(title, quote=True)}'>🎯</span>")
    return out


def deep_dive_block(it):
    d = DEEP_DIVE.get(it["cve_id"])
    if not d:
        return ""
    # KEV掲載項目は対応分析、MCSS両方該当などKEV未掲載項目は警戒分析。
    heading = "深掘り — KEV対応分析" if it.get("kev") else "深掘り — 警戒分析"
    return (f"<section class='deepdive'><h2>{heading}</h2>"
            f"{d.get('html', '')}</section>")


def cwe_block(it):
    blocks = []
    for cid in it.get("cwe_ids", []):
        e = CWE_MASTER.get(cid)
        if not e:
            continue
        num = cid.split("-")[-1]
        blocks.append(
            f"<p class='desc'><strong>{esc(cid)}｜{esc(e['name_ja'])}</strong>"
            f"（{esc(e['name_en'])}）</p>"
            f"<p class='desc'>{esc(e['summary'])}</p>"
            f"<p class='desc'>一般的な影響：{esc(e['impact'])}</p>"
            f"<p class='sub'><a href='https://cwe.mitre.org/data/definitions/"
            f"{num}.html'>MITRE公式原典</a></p>")
    if not blocks:
        return ""
    return ("<h2>弱点の解説</h2>" + "".join(blocks)
            + "<p class='sub'>上記は弱点一般の説明です。"
              "このCVEで実際に生じる影響は、日本語要約とCVSSをご確認ください。</p>")


def render_detail(it):
    kev = "<span class='badge'>KEV</span>" if it.get("kev") else ""
    kev += mcss_badge(it)
    rows = [
        ("ベンダー", esc(it.get("vendor"))),
        ("製品", "<br>".join(esc(p) for p in it.get("products", [])) or "-"),
        ("CVSS", cvss_label(it) + (
            f"<br><span class='sub'>{cvss_facts(it.get('cvss'))}</span>"
            f"<br><span class='sub'>{esc((it.get('cvss') or {}).get('vector'))}</span>"
            if it.get("cvss") else "")),
        ("CWE", "<br>".join(
            esc(c + ("｜" + CWE_MASTER[c]["name_ja"]
                     if c in CWE_MASTER else ""))
            for c in it.get("cwe_ids", [])) or "-"),
        ("採番CNA", esc(it.get("assigner"))),
        ("CVE公開", f"{fmt_jst_year(it.get('date_published'))} JST"),
        ("CVE更新", f"{fmt_jst_year(it.get('date_updated'))} JST"),
        ("ARGUS検知", f"{fmt_jst_year(it.get('first_seen_at'))} JST"),
    ]
    if it.get("epss"):
        e = it["epss"]
        rows.insert(3, ("EPSS（悪用確率）",
                        f"<span class='{epss_class(e['score'])}'>"
                        f"{e['score'] * 100:.1f}%</span>"
                        f"<br><span class='sub'>全CVE中 上位"
                        f"{(1 - e['percentile']) * 100:.1f}%"
                        f"（{esc(e.get('date'))} 時点・FIRST公式）</span>"))
    for model, badges, label in (("v1", MCSS_BADGES, "MCSS V1"),
                                 ("v2", MCSS_V2_BADGES, "MCSS V2")):
        hit = mcss_hit(it, model)
        if it["cve_id"] in badges or hit:
            value = "該当"
            if hit:
                value += (f" 🎯 KEV登録より{hit.get('days_before')}日前"
                          f"に警戒（判定 {esc(hit.get('judged_on'))}／"
                          f"KEV登録 {esc(hit.get('kev_on'))}）")
            rows.append((label, value))
    if it.get("kev"):
        rows.append(("KEV追加日", esc(it["kev"].get("date_added"))))
    if it.get("ssvc"):
        opts = it["ssvc"].get("options") or {}
        rows.append(("SSVC（CISA判定）", esc(ssvc_ja(opts)).replace("\n", "<br>")))
    table = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows)

    if it.get("summary_ja"):
        summary_block = (f"<p class='desc'>"
                         f"{esc(sanitize_summary_ja(it['summary_ja'])).replace('。', '。' + chr(10))}</p>")
    else:
        summary_block = (f"<p class='desc'>"
                         f"{esc(template_summary_ja(it)).replace('。', '。' + chr(10))}</p>"
                         "<p class='sub'>構造化情報からの機械生成概要です。"
                         "警戒分は巡回で日本語要約に置き換わります。</p>")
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
<title>{esc(it['cve_id'])} — ARGUS 脆弱性情報</title>
<link rel="stylesheet" href="../style.css">{ADSENSE_HEAD}</head><body><main>{NAV}
<p class="sub"><a href="../index.html">← 一覧へ戻る</a></p>
<h1>{esc(it['cve_id'])}{kev}</h1>
<table>{table}</table>
{deep_dive_block(it)}
{cwe_block(it)}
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



def mcss_watch_items(ledger):
    """MCSS WATCH掲載対象: 既存掲載基準では対象外（台帳のみ）だが
    MCSS V1またはV2に該当したもの。判定結果のみを使い、
    判定ロジックは持たない。"""
    return [it for it in ledger["items"]
            if tier_of(it) == "ledger"
            and (it["cve_id"] in MCSS_BADGES
                 or it["cve_id"] in MCSS_V2_BADGES)]


def render_mcss_index(ledger):
    items = mcss_watch_items(ledger)
    vendor_names = sorted({it.get("vendor") for it in items
                           if it.get("vendor")})
    vendor_options = "".join(
        f'<option value="{html.escape(v, quote=True)}">'
        f'{html.escape(v)}</option>' for v in vendor_names)
    cards = "".join(card_html(it) for it in items)
    body = (f"<section class='tier'><h2>MCSS該当"
            f"<span class='count' data-total='{len(items)}'>"
            f"（{len(items)}件）</span></h2>"
            f"<div class='cards'>{cards}</div></section>")
    return f"""<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MCSS WATCH — ARGUS</title>
<link rel="stylesheet" href="style.css">{ADSENSE_HEAD}</head><body><main>{NAV_MCSS}
<h1>MCSS WATCH</h1>
<p class="meta">{len(items)} 件／的中🎯 {len(MCSS_HITS)} 件（V1 {sum(1 for h in MCSS_HITS.values() if 'v1' in h)} 件・V2 {sum(1 for h in MCSS_HITS.values() if 'v2' in h)} 件）／台帳更新 {html.escape(str(ledger.get('updated_at')))} (UTC)／出典 CVEProject/cvelistV5</p>
<details class="about"><summary>MCSSについて</summary>
<p class="meta">脆弱性速報台帳の掲載基準では対象外だが、ARGUS独自の警戒優先度判定（MCSS V1またはV2）に該当した脆弱性の一覧／{len(items)} 件／台帳更新 {html.escape(str(ledger.get('updated_at')))} (UTC)／出典 CVEProject/cvelistV5</p>
<p class="meta">MCSS V1＝CVSSを補完する独自判定／MCSS V2＝CVSSに依存しない独自判定。両方に該当する場合は両方のバッジを表示します。</p>
<p class="meta">的中🎯 {len(MCSS_HITS)} 件（V1 {sum(1 for h in MCSS_HITS.values() if 'v1' in h)} 件・V2 {sum(1 for h in MCSS_HITS.values() if 'v2' in h)} 件）／MCSS該当と判定した後にKEV登録された脆弱性に🎯を表示します。的中した脆弱性は警戒レーンへ移るため、この一覧には残りません。</p>
</details>
<div class="controls">
<input id="q" type="search" placeholder="CVE番号・ベンダー・製品・CWEで検索">
<select id="vendor"><option value="">全ベンダー</option>{vendor_options}</select>
<select id="sort">
<option value="published">CVE公開が新しい順</option>
<option value="detected">ARGUS検知が新しい順</option>
<option value="score">CVSSが高い順</option><option value="epss">EPSSが高い順</option>
<option value="mcssBoth">MCSS両方該当が先</option>
<option value="mcssV1">MCSS V1該当が先</option>
<option value="mcssV2">MCSS V2該当が先</option>
</select>
<label class="kevonly"><input id="kev" type="checkbox"> KEVのみ</label>
<span id="hit" class="meta"></span>
</div>
{body}
<footer>{LICENCE}</footer>
<script>
{INDEX_SCRIPT}</script>
</main></body></html>
"""


def write_kev_index(ledger):
    """KEV掲載分だけの軽量索引 data/kev_index.json を書く。

    台帳32分割後、KEV深掘りの対象選定（ChatGPT）が32シャード全読み
    しなくて済むようにするための索引。KEV追加日の新しい順。
    詳細は shard 番号の data/ledger/NN.json を参照。
    """
    rows = []
    for it in ledger["items"]:
        kev = it.get("kev")
        if not kev:
            continue
        num = int(it["cve_id"].rsplit("-", 1)[1])
        rows.append({
            "cve_id": it["cve_id"],
            "vendor": it.get("vendor"),
            "products": it.get("products"),
            "title": it.get("title"),
            "cvss_score": (it.get("cvss") or {}).get("score"),
            "kev_date_added": kev.get("date_added"),
            "kev_reference": kev.get("reference"),
            "epss_score": (it.get("epss") or {}).get("score"),
            "summary_ja": sanitize_summary_ja(it.get("summary_ja")),
            "shard": f"{num % 32:02d}",
        })
    rows.sort(key=lambda r: (r["kev_date_added"] or "", r["cve_id"]),
              reverse=True)
    index = {"updated_at": ledger.get("updated_at"),
             "count": len(rows), "items": rows}
    with open(os.path.join(ROOT, "data", "kev_index.json"), "w",
              encoding="utf-8") as f:
        json.dump(index, f, ensure_ascii=False, indent=1)


def write_mcss_both_index(ledger):
    """MCSS V1・V2両方該当分だけの軽量索引 data/mcss_both_index.json。

    KEV深掘りの対象が尽きたとき、深掘り対象選定（ChatGPT）が
    MCSS両方該当の未深掘り項目を選べるようにするための索引。
    深掘り公開済みを除き、公開日の新しい順に最大100件だけ載せる
    （公開が進むと次の候補が繰り上がる）。判定ロジックは非公開側にあり、ここでは
    結果JSON（mcss_badges.json / mcss_v2_badges.json）の積集合を
    台帳情報と突き合わせるだけ。詳細は shard 番号の
    data/ledger/NN.json を参照。
    """
    both = MCSS_BADGES & MCSS_V2_BADGES
    rows = []
    for it in ledger["items"]:
        if it["cve_id"] not in both:
            continue
        num = int(it["cve_id"].rsplit("-", 1)[1])
        rows.append({
            "cve_id": it["cve_id"],
            "vendor": it.get("vendor"),
            "products": it.get("products"),
            "title": it.get("title"),
            "cvss_score": (it.get("cvss") or {}).get("score"),
            "epss_score": (it.get("epss") or {}).get("score"),
            "date_published": it.get("date_published"),
            "kev_date_added": (it.get("kev") or {}).get("date_added"),
            "deep_dive_published": it["cve_id"] in DEEP_DIVE,
            "shard": f"{num % 32:02d}",
        })
    rows.sort(key=lambda r: (r["date_published"] or "", r["cve_id"]),
              reverse=True)
    unpublished = [r for r in rows if not r["deep_dive_published"]]
    index = {"updated_at": ledger.get("updated_at"),
             "count": len(rows), "unpublished_count": len(unpublished),
             "items": unpublished[:100]}
    with open(os.path.join(ROOT, "data", "mcss_both_index.json"), "w",
              encoding="utf-8") as f:
        json.dump(index, f, ensure_ascii=False, separators=(",", ":"))


def write_outputs(ledger):
    save_ledger(ledger)
    write_kev_index(ledger)
    write_mcss_both_index(ledger)
    with open(os.path.join(ROOT, "style.css"), "w", encoding="utf-8") as f:
        f.write(CSS)
    with open(INDEX_PATH, "w", encoding="utf-8") as f:
        f.write(render_index(ledger))
    with open(os.path.join(ROOT, "mcss.html"), "w", encoding="utf-8") as f:
        f.write(render_mcss_index(ledger))
    os.makedirs("cve", exist_ok=True)
    mcss_ids = {it["cve_id"] for it in mcss_watch_items(ledger)}
    listed = set()
    for it in ledger["items"]:
        if tier_of(it) == "ledger" and it["cve_id"] not in mcss_ids:
            continue
        listed.add(f"{it['cve_id']}.html")
        with open(f"cve/{it['cve_id']}.html", "w", encoding="utf-8") as f:
            f.write(render_detail(it))
    for name in os.listdir("cve"):
        if name.endswith(".html") and name not in listed:
            os.remove(os.path.join("cve", name))


def main():
    cna_map, alias_map = load_vendors()
    ledger = load_ledger()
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
                              "summary_at", "epss", "epss_checked"):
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
    if os.environ.get("FORCE_LOOKBACK_HOURS"):
        # One-off seeding after vendor-list expansion: re-scan a fixed
        # window regardless of checkpoint. Merging is idempotent and
        # summary_ja / first_seen_at are preserved.
        since = (dt.datetime.now(dt.timezone.utc)
                 - dt.timedelta(hours=float(
                     os.environ["FORCE_LOOKBACK_HOURS"]))
                 ).strftime("%Y-%m-%dT%H:%M:%S")
        window = [b for b in batches if b.get("fetchTime", "") >= since]
    elif checkpoint:
        window = [b for b in batches if b.get("fetchTime", "") > checkpoint]
    else:
        since = (dt.datetime.now(dt.timezone.utc)
                 - dt.timedelta(hours=LOOKBACK_HOURS)).strftime("%Y-%m-%dT%H:%M:%S")
        window = [b for b in batches if b.get("fetchTime", "") >= since]
    if not window:
        print("no new delta batches")
        if update_epss(items):
            ledger["items"] = sorted(
                items.values(),
                key=lambda x: (x.get("date_published") or "", x["cve_id"]),
                reverse=True)
            ledger["count"] = len(ledger["items"])
            ledger["updated_at"] = now_iso()
            write_outputs(ledger)
            print("EPSSのみ更新")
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
            exception = False
            if not vendor:
                # Exception lane: outside the vendor list, keep only
                # exploited items (KEV or SSVC Exploitation=active) so
                # a MOVEit-class incident is not missed.
                cna = record.get("containers", {}).get("cna", {})
                affected = cna.get("affected") or []
                name = (affected[0].get("vendor") if affected else None) \
                    or record.get("cveMetadata", {}).get("assignerShortName") \
                    or "不明"
                vendor = {"id": "exception", "name": name}
                exception = True
            item = to_item(record, vendor, seen_at)
            if exception:
                if not is_exploited(item):
                    continue
                item["exception_lane"] = True
            if not item["cve_id"]:
                continue
            old = items.get(item["cve_id"])
            if old:
                item["first_seen_at"] = old["first_seen_at"]
                for k in ("summary_ja", "summary_source_hash",
                          "summary_at", "epss", "epss_checked"):
                    if old.get(k):
                        item[k] = old[k]
            items[item["cve_id"]] = item
            matched += 1
    print(f"matched vendor records: {matched}")

    update_epss(items)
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
    write_outputs(ledger)
    print(f"ledger updated: {ledger['count']} items")
    return 0


if __name__ == "__main__":
    sys.exit(main())
