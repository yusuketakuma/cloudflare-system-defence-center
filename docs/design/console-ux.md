# Console UI/UX 再構築の設計

2026-12-02。対象は `fleet/console-ui.js`（表示部品）と `fleet/console.js`（概要・端末・監査の組み立て）。API・DB・権限・実行flagは変更しない。

## 出発点にした考え方

一般的な管理画面は「領域ごとのページ」が主語で、利用者がページを巡回して状況を組み立てる。このConsoleは逆に、**いま起きている状況を主語にする**。

1. **文章で答える（状況ブリーフィング）** — 最上部は数値の羅列ではなく、最も重い状態を言葉で言い切る1行と、同じ画面の集計から作る平文の要約。評価語や推定は足さない。
2. **証拠を混ぜない端末表現（バイタルリング）** — 通信・プロセス・時計・観測は独立した証拠なので、1つの「健全性スコア」に潰さず輪の4区画にそのまま出す。不明は破線で、色だけに頼らない。
3. **全領域を1本の時間軸へ（イベントの流れ）** — 端末・登録／配布・更新／支援・診断／閲覧・出力を領域laneに並べ、直近7日・4時間枠で「いつ・どこで動いたか」を1枚で示す。件数だけを符号化し、自由形式のresultから成否を推定しない。
4. **画面が問題に合わせて並び替わる（深刻度順の自己再編）** — 支援・段階配信・受付量などの領域panelは、要対応→注意→平常の順に自動で並ぶ。同じ深刻度では既定の順を保つ。
5. **探す操作を1か所へ（検索パレット）** — `Ctrl/⌘+K` または `/` で、全画面・このページの全セクション・一覧中の端末へ直接移動する。メニュー階層を覚える必要をなくす。

## 調査で採用した原則

- 判断から逆算し、最上部に答え、次に現況、推移、注目点、調査用の表の順に置く（Vectra、Chronosphere）。
- 要約の各要素は、それを説明する詳細へ必ずリンクする。キューから証拠までの移動回数を減らす（Vectra、Splunk）。
- 色の意味を全panelで固定し、色だけで意味を運ばない。文字4.5:1、図形3:1を目安にする（Chronosphere、Deque）。
- 対話型グラフの要素はキーボードだけで到達・操作でき、tooltipの内容はフォーカスでも読める。代替として表を必ず用意する（Deque）。
- 判断を変えない表・指標は減らし、1画面へ集約して道具の切替を減らす（Chronosphere、Splunk）。

出典: <https://www.vectra.ai/blog/how-to-design-better-security-dashboards> / <https://chronosphere.io/learn/observability-dashboard-experience/> / <https://www.deque.com/blog/how-to-make-interactive-charts-accessible/> / <https://www.splunk.com/en_us/blog/ciso-circle/human-centered-soc-design.html>

## 守った制約

- CSPは変更しない。nonce付きの `<style>` / `<script>` 各1つだけで、`style=""`・`<img>`・`data:`・外部assetを出さない。
- scriptなしでも全値を読める（SVGの `<title>`、表ビュー、通常リンク）。検索・配色切替・絞り込みの操作部品はscriptが動いたときだけ現れる。
- 共通scriptはページ固有のform scriptの後に `try/catch` で隔離して実行する。表示強化の失敗で保存・承認の処理を止めない。
- 信頼できない文字列はサーバー側でescapeし、script側は `textContent` だけで挿入する。
- 顧客scopeの「イベントの流れ」は監査一覧と同じguard条件で集計する。既存の閲覧範囲を広げない。
- 状態色は予約色で、icon・labelと必ず併記。ライト／ダークの状態色は dataviz の検証scriptで CVD・通常視・contrast を確認した値（ダークは `#4a9be8` / `#c49710` / `#d9434a` on `#152330`）。

## 部品（`fleet/console-ui.js`）

| 部品 | 役割 |
|---|---|
| `statusBanner` | 最も重い状態の1行、tone別件数、平文の要約 |
| `vitalGlyph` / `vitalStrip` | 端末の独立した証拠を輪で表示。一覧は重い端末から |
| `eventRiver` | 領域lane × 時間枠の件数。円はフォーカス可能で内訳をtooltip表示 |
| `heatmap` | 日 × 時間帯の件数（監査画面） |
| `sparkline` / `kpi({trend})` | KPIタイル内の推移 |
| `arrange` | 領域panelを深刻度順に並べる |
| `table({sortable,id})` / `filterBox` | 並べ替えと、その場の絞り込み |
| `RUNTIME` | 配色切替、検索パレット、ページ内目次、tooltip、矢印キーでのグラフ移動 |

## 段階計画

- **フェーズ1（本変更）**: 配色トークンとダーク対応、共通script、上記部品、自社・顧客の概要、端末一覧、監査画面。
- **フェーズ2**: 端末詳細・構成（inventory）・telemetry詳細を同じ部品へ移行し、telemetryの時系列（容量・job滞留・error数）をグラフ化する。
- **フェーズ3**: サポート案件・段階配信・初回設定の各画面を移行。操作formを「確認→実行」の一貫した型に揃える。
- **フェーズ4**: 時刻を巻き戻して当時の状態を見る表示、概要からページ遷移せずに詳細を開く表示。どちらも読取りAPIの追加が要るため、設計判断を先に行う。
