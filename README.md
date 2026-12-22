# ARGUS-VULN-WATCH

ARGUSの新コンテンツ「脆弱性速報台帳」の最小構成試作。

GitHubのCVEProject/cvelistV5を15分ごとに確認し、主要ベンダー（`vendors.json`、現在は仮の5社）に該当するCVEレコードだけを厳選して `data/ledger.json` に蓄積、`index.html` の一覧を自動生成する。判定と日本語表示は機械処理のみで、AIの判断は挟まない。

## 仕組み

- `.github/workflows/vuln-watch.yml` が15分ごとに `scripts/ingest.py` を実行する
- 前回チェックポイント以降に変わったCVEレコードだけをcvelistV5のdeltaLogから取得する
- CNAコード（`assignerShortName`）または影響ベンダー名が台帳に一致したものだけ掲載する
- 台帳に変化があった回だけコミットする。変化がなければ何も書かない
- 初回検知時刻（`first_seen_at`）を保持し、CVE公開時刻と並べて表示する

## 方針

- 全CVEは載せない。厳選基準は公開し、ベンダー台帳もこのリポジトリで公開する
- 早期監視のチャット通知は行わない。サイト反映のみ
- 出典はCVE Program（CVEProject/cvelistV5）。CVEデータの利用はCVE Program Terms of Useに従う

ベンダー範囲、警戒レベル、詳細ページは今後決める。まずは配管が回ることの確認が目的。

## 台帳に取る項目

表示は厳選するが、台帳には構造化情報をすべて取る。説明文、影響製品とバージョン範囲、CPE、CWE、CVSS全バージョン、対策・回避策、参考リンクとタグ、CISAのSSVC判定とKEV追加日、予約・公開・更新時刻。exploit/PoCそのものは載せず存在の有無のみ、クレジットは種別のみ。

## ライセンス表示

CVE data: Copyright © The MITRE Corporation. CVE is a registered trademark of The MITRE Corporation. Used under the CVE Program Terms of Use, which grant a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright licence to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute CVE, provided MITRE's copyright designation and this licence are reproduced in any copy.
