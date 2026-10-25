# PR-06 Cloudflare 配備記録（CSDC-PR06-DEPLOY-ST）

実施日: 2026-10-22（JST）。実施者は Claude（Codex が利用枠上限のため単独運用。ユーザー指示「Codex停止扱いで引継ぐ」「workers.dev＋Access（逸脱を記録）」）。新規の有料契約はしていない。

## 配備したもの

| 資源 | 内容 |
| --- | --- |
| D1 `sdc-fleet-self-test` | migration 0001〜0003 を適用済み（[実 D1 確認](r1-pr06-d1-verification.md)） |
| Worker `sdc-fleet-ingest` | `https://sdc-fleet-ingest.phcs.workers.dev`。設定は `fleet/self-test/ingest.jsonc`。Secret は `FLEET_KEK` だけで、`openssl rand` から標準入力で直接設定し、値は表示・保存していない。cron は10分ごと。preview URL は無効 |
| Worker `sdc-console` | `https://sdc-console.phcs.workers.dev`。設定は `fleet/self-test/console.jsonc`。Secret は `CSRF_SECRET` だけ。`FLEET_KEK` などの他の binding はない。preview URL は無効 |
| Access | Worker Access（All traffic、本番と preview の両方）。ポリシーは既存の「Central Master Operators」（所有者のメールアドレス1件を Allow）。セッションは24時間。issuer は `https://phcs.cloudflareaccess.com`、AUD は console の vars に設定済み |

## 確認結果（外部からの curl）

| 対象 | 結果 |
| --- | --- |
| ingest `GET /health` | 200、`{"code":"ok"}` だけを返す |
| ingest のクエリ付き URL・http | 403 |
| ingest の未知の経路 | 400 |
| ingest の不正 token による claim | 401 `TOKEN_DENIED`（実 D1 を照会できている） |
| console の Access 適用前、JWT なし | 401 `ACCESS_DENIED` |
| console の Access 適用後、JWT なし・偽の JWT | 302 で Access のログインへ転送 |

## 実 Access でのログイン確認（修正後）

所有者が Chrome で Access（メールのワンタイム PIN）にログインし、console の表示を確認した。D1 の `audit_events` には、2026-10-22 14:20〜14:21（UTC）に `actor_kind=admin` の `CONSOLE_VIEWED` が6件（devices・enrollments・audit）記録された。これにより、実 Access JWT の RS256 署名・iss・aud の検証、primary D1 での current membership の解決、閲覧監査の条件付き commit が実環境で動くことを確認した。

端末詳細画面は、端末が未登録のため未確認。Claude の操作タブは所有者のログインセッションを共有していないため、画面の目視確認は所有者による。キーボード操作・狭い画面幅・XSS の実画面確認は未実施。

## 実環境で見つかった不具合と修正

- **症状**: Access でログインした後も、console が 503 `ACCESS_UNAVAILABLE` を返した。
- **原因**: Workers のランタイム（workerd）は `fetch` の `redirect: 'error'` を受け付けず、TypeError を投げる（「"error" won't be implemented」）。`fleet/access.js` の JWKS 取得がこの指定を使っていたため、必ず失敗していた。ローカルの `wrangler dev` で `error` は throw、`manual`・`follow` は 200 になることを再現した。Node のモック fetch を使う合成テストでは検出できなかった。
- **修正**: `fleet/access.js` と、同じ指定をしていた R0 の `src/cloudflare.js`（未配備）を `redirect: 'manual'` に変えた。既存の `!r.ok` / `!response.ok` の検査が 3xx をすべて拒否するので、リダイレクトをたどらない意図は保たれる。`npm run check` は成功、合成テストは 87/87 が成功した（ホストの Node で実行）。console を再配備した（Version `08a787c5`）。
- **影響**: R1 Cloud candidate2 と R0 の固定 hash は、この2ファイルについて変わった。修正後の独立レビューは未実施（Codex は利用枠上限）。

## 仕様からの逸脱（受入票に記録が必要）

1. **workers.dev の使用（§06）**: このアカウントには zone がないため、ユーザーの判断で workers.dev を使った。コードは指定ホスト以外・http・クエリを拒否する。管理画面は Access で保護している。
2. **edge の rate limit がない（runbook 手順4）**: WAF の rate limiting は zone に付くため、workers.dev には設定できない。ingest の未認証 401（claim・HMAC の失敗）は admission counter の外にある。費用は Workers Standard の従量課金の範囲で発生し得る。請求アラート・費用上限は未設定。
3. **MFA なし（§06 の図「Access + MFA」）**: Access のログインはメールのワンタイム PIN で、MFA デバイスは未登録である。
5. **Mac の前提（AUTH-02・§16）**: ユーザーの判断で、FileVault 無効・専用 OS ユーザーなし（現在の管理者ユーザー）のまま接続する。正式な R1 の受入とは扱わない。Connector は稼働中の `~/.mcs` を変更せず、candidate5（tree `7149c6dd…`、17ファイルの hash 一致を確認）の隔離作業ツリー `test-results/hermes-mcs-r1` から、runtime の Python（Hermes venv 3.14.8）で実行する。`mcs connect` は `~/.mcs/config.json` に `sdc` キーを追加する。稼働中の版の `validate_config` は未知のキーを警告扱いにするだけで、エラーにはしない（`mcs/core/mcs_config.py:286-293`）。`~/.mcs-security`（0700）と `endpoint.json`（0600。origin・audience・environment だけ）を配置済み。
4. **KEK のバックアップなし**: `FLEET_KEK` は Worker Secret にだけ存在し、読み出せない。失った場合や再設定した場合は、既存の端末資格情報を復号できなくなり、再登録が必要になる（自社検証として許容）。

## 未完了（ユーザーの判断・操作が必要）

- **D1 の初期化（runbook 手順3）は完了**: `tenants(self)`、`installations(self,self,'self-test','自社検証')`、`admin_memberships`（issuer と、所有者の Access user ID を sub とする operator_owner、1件）、`request_limits(1000/1000/10000)`。管理者権限の付与は Claude Code の自動判定でいったん拒否され、ユーザーの明示許可（「Claude に実行させてよい」）を受けて実行した。
- 次の作業: Access ログイン（メールのワンタイム PIN はユーザーが入力する）による console 4画面の実操作、登録コードの発行、Mac 側の接続（FileVault・専用ユーザーの判断待ち）、24時間の負荷計測、撤去。
- R1 の実機受入・有効化・MVP の準備完了は、いずれも false のままである。

## Mac 接続と画面改修（2026-10-22 23:30〜23:47 JST）

- **登録**: 所有者が管理画面で登録コードを発行し、Mac の CLI へ入力した（登録コードの入力は Claude が行わない）。Mac 側の fingerprint（鍵を表示せずに計算）と管理画面の表示が一致し（`887cc154…`）、環境・別名も一致したため、Claude が管理者承認し、CLI で同意した。端末は active になった。
- **不具合2（修正済み）**: Cloudflare のエッジが Python 標準の User-Agent を error 1010 で拒否し、claim が Worker に届かなかった。`adapters/sdc/transport.py` で `User-Agent: sdc-connector/<版>` を送るよう修正し、回帰の検査を追加した。SDC 関連テスト 76件、gates 10/10、ruff がすべて成功した。MCS 候補は candidate5 から変わった。
- **送信**: 1回目（launchd の kickstart）と2回目（手動 tick）がどちらも `SDC_ACCEPTED`。clock は ok。2回目から版・プロセスが表示に反映された（Python 3.14.8 / macOS 26.5 / Connector 0.1.0 / running / hermes / seq 2）。配備版は、作業ツリーに未 commit の変更があるため未取得（契約どおり）。
- **未解決（launchd の撤去）**: 23:32:59 に、稼働中の MCS（パッチ未適用）のサービス管理が設定を同期し、`local.mcs-*` の名前空間にある `local.mcs-sdc` を撤去した（`~/.mcs/data/service_manifest.json`）。隔離作業ツリーからの launchd 導入は、稼働中の MCS と両立しない。定期送信は止まっている。解決には、稼働中の `~/.mcs` へパッチを適用する（ユーザーの明示承認が必要）か、検証用に別ラベルを使う必要がある。
- **画面改修（ユーザー指示）**: すべての時刻を日本時間（JST）で表示するようにした。`/` を概要画面とし、システムの段階・有効な機能と未実装の機能、端末の全表示軸、要確認の端末、登録待ち、受付量と上限、最近の監査を1画面にまとめた。一覧と詳細は日本語ラベル付きの全項目にした。合成テストは 88件すべて成功し、console を再配備した（Version `3225f71a`）。修正後の独立レビューは未実施。

## 稼働中 MCS へのパッチ適用（ユーザー指示「稼働中のMCSにパッチ適用」）

- 稼働中の `~/.mcs` の HEAD は `e8851aad` から `1f172c7e` へ自動更新されていた（間の4 commit は Slack・LINE WORKS・診断の変更で、SDC のパッチが触るファイルとは重ならない）。
- パッチは `integrations/hermes-mcs/hermes-mcs-r1-live-20261022.patch`（candidate5 ＋ User-Agent 修正、sha256 先頭 `8c98477a8eaab027`）。生成文書 `docs/development/DEVELOPMENT.md` だけは新しい HEAD に当たらないため除外した（実行時の動作には影響しない。稼働中の HEAD の時点ですでに生成ブロックが古いと判定されている）。
- 適用後の状態: 変更 `ci/gates.py`・`mcs/ops/mcs_cli.py`・`mcs/ops/service_contract.py`、新規は SDC の各ファイル。gates 10/10、py_compile 成功。テストは同じ内容で作業ツリーで実施済み（稼働中のチェックアウトでは suite を実行しない規約に従った）。
- 戻し方: `git -C ~/.mcs apply -R --exclude=docs/development/DEVELOPMENT.md <パッチ>`。
- 注意: 追跡ファイルに未 commit の変更があるため、毎朝の自動更新（MCS update check）が変更を検出して止まる可能性がある。
- launchd の再導入（稼働中の CLI での `mcs connect`）は Claude Code の自動判定で拒否されたため、ユーザーが実行する。
- ユーザーが稼働中の CLI で `mcs connect` を実行した。`local.mcs-sdc` は `~/.mcs/mcs/ops/sdc_tick.py` から導入され、config の `sdc.enabled=true` により稼働中のサービス管理の管理対象になった。23:57:53 JST に launchd による定期送信（seq 3）が `SDC_ACCEPTED`、clock ok。定期送信の復旧を確認した。
- 残り: 24時間の負荷計測（接続前の基準値なし）、障害隔離・オフライン・撤去の実機確認、WAF（保留）、独立レビュー（今回の修正すべて未実施）、R1 の正式受入（FileVault・専用ユーザーの逸脱あり）。

## 24時間の負荷計測（2026-10-23 開始）

- 仕様 §16・runbook「24時間の負荷・障害隔離・撤去」に沿って、R1 受入の次の工程として開始した。
- tick 1回の実測（`/usr/bin/time -l`、稼働中の版）: CPU 0.11秒（user 0.07 + sys 0.04）、最大 RSS 約 30 MiB。予算の CPU p95 ≤ 2秒・RSS ≤ 64 MiB の範囲内である（1回分の測定で、p95 ではない）。
- 24時間の記録: `test-results/r1-load-24h.csv` に5分ごとに記録する（送信番号・結果・時計・破棄数・状態ファイルのサイズ・launchd の読み込み・tick プロセスの残存数）。送信量は、受理された送信数×1件あたりのサイズ（約 400 bytes）から見積もる。
- 業務処理の p95 悪化（≤ 10%）は、接続前の基準値がないため判定できない。障害隔離・オフライン・撤去の実機確認は未実施。
