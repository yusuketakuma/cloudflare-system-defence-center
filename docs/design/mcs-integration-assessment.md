# hermes-mcs 接続点の調査（R1 Mac Connector）

作業ID: CSDC-R1-MCS-RECON（2026-10-22）。読み取り専用の調査記録であり、実装・配備・hermes-mcs 変更の承認ではない。

## 調査の方法と制約

- 対象は稼働中のチェックアウト `~/.mcs`。HEAD は `e8851aad20bcefc7f58c1bc53d41ddd4d70a0033`（`docs: bind release guide link to v1.0.29`）。
- 作業ツリーには触れず、`git show HEAD:<path>`・`git diff`・`git ls-files` だけで読んだ。モジュールの import、doctor やテストの実行、サービス操作、実DB・秘密・Keychain への接続はしていない。
- 稼働中のチェックアウトには未追跡ファイルが1つある。中身は確認しておらず、変更もしていない。実装は必ず別の git worktree で行う（hermes-mcs の AGENTS.md「導入先 `~/.mcs` は稼働中の checkout」）。

## 仕様 §29 の参照 commit との差

参照 commit `6940d135f0e642b932b7164869f199e7cef89503` は HEAD の祖先で、HEAD までに 74 commit ある。

| 仕様の参照 | 参照時 blob | HEAD blob | 差分 |
| --- | --- | --- | --- |
| [G01] `mcs/ops/mcs_cli.py` | `371cee64…` | `371cee64…` | なし。ただし実ファイルは148行で、仕様の「1〜170行」とは合わない（内容は同一） |
| [G02] `mcs/ops/mcs_update.py` | `3cf33a4e…` | `c01fb6fd…` | 3か所。OSError のメッセージを型名だけにする、marker を `O_NOFOLLOW` かつ 0600 で作成する、rollback 判定のコメント修正。R1 は mcs_update を呼ばないため影響なし |
| [G03] `mcs/ops/service_management.py` | `2f46a87b…` | `2f46a87b…` | なし |
| [G04] `AGENTS.md` | `64f31cd6…` | `c7b8bde0…` | 大幅に書き直されている（+81/−174）。下記「守るべき規約」は HEAD の版から抽出した |

実装を始めるときは、その時点の HEAD とここで記録した commit との差を再確認する（仕様 §29）。

## 守るべき規約（hermes-mcs の AGENTS.md・SECURITY.md）

- 収集・解析コアは標準ライブラリのみ。例外の許可リストは `ci/gates.py` が持ち、通常の adapter へ広げない。
- テストは一時DBとスタブのみ。実 MCS・Keychain・原本DB・ローカル LLM へは一切アクセスしない。fixture は完全合成とし、実投稿の匿名化も不可。
- 通信は no-redirect・no-proxy。Bearer 等の資格情報は、許可した送信先以外へ送らない。
- 実行時の挙動を変えたら、同じ作業の中で `changes/<識別子>.json`（日本語）を作る。
- `mcs/**/*.py` を追加したら `python3 scripts/development/update_readme.py` を実行する。生成部分は手で編集しない。
- `deployment/` を編集しても実機には適用されない。常駐サービスの再起動と実データの変更は、ユーザーが明示した範囲だけ行う。
- 検証コマンド: `scripts/run_tests.sh`（一時 HOME・`env -i` で隔離）、`ruff check …`、`python3 ci/gates.py`、`python3 ci/mine_gates.py --check`。`mcs setup check` / `doctor` は実機診断なので、合成テストの代わりに実行しない。

## 接続点ごとの結論

### 1. CLI 入口（`mcs/ops/mcs_cli.py`）

- 現在のコマンドは `install / update / setup / doctor / drug / recover` だけで、`connect / connection / disconnect / rotate-key` は存在しない（仕様 §09 の注記どおり、追加予定）。
- 最小の接続点は、`choices` に4つを追加し、`match` に `case "connect" | ...:` を足して、新しい adapter の `main(rest)` へ委譲する形。既存の `drug` / `setup` と同じ遅延 import の流儀にそろえる。
- 委譲は `MCS_LIFECYCLE_PINNED` の判定と `mcs_runtime.python_executable(load_config())` への `os.execv` の **後** に置く。こうすれば、Connector は常に選択済みの実行環境の Python で動き、PATH 上の任意の python を使わない（仕様 §15）。
- 登録トークンは `getpass` で読み、argv・環境変数・ログへ置かない。既存 CLI も秘密を argv で受けていない。

### 2. 常駐の登録（`service_contract.py` / `service_management.py`）

- launchd の管理対象は `service_contract.desired_agent_labels(cfg)` が決める。Hermes 経路では `AGENT_LABELS`（watcher 3＋常駐 2）、standalone 経路では `[ai.mcs.standalone, local.mcs-health]` を返す。
- **注意**: `owns_agent()` は `local.mcs-*`・`ai.mcs.extract-*`・`ai.mcs.cron.*`・`ai.mcs.standalone` を MCS が管理する名前空間として扱う。`sync_agents()` は、この名前空間にあって desired に含まれない導入済み plist を `retire_agents()` で bootout・撤去する。したがって、Connector の plist を `local.mcs-sdc` のような名前で置き、desired に登録しないと、次の `mcs setup services` で自動的に撤去される。
- 最小の接続点:
  - `service_contract.py` に `SDC_LABEL` を定義する。
  - `desired_agent_labels(cfg)` で、Connector が明示的に有効なとき **だけ**、Hermes・standalone の **両方の分岐** にラベルを加える。既定では無効にし、導入しただけで送信が始まらないようにする（INV-08）。
  - `deployment/launchagents/<SDC_LABEL>.plist` を追加する。`local.mcs-health.plist` と同じ形（`__PYTHON__`・`__REPO__`・`__DATA__` の置換、`Umask 63`、`StartInterval 300`、`RunAtLoad false`）にする。
- 撤去（`mcs disconnect`）は `retire_agents()` を再利用する。新しい汎用 scheduler は作らない（仕様 §15）。
- `scheduled_jobs.CRON_JOBS` は Hermes cron／standalone scheduler の6ジョブで、1時間の timeout wrapper が付く。Connector の tick は60秒上限の独立した短時間ジョブなので、ここには **入れない**。launchd agent として分離するほうが、停止・撤去を Connector だけに閉じられる。
- launchd の `StartInterval` には jitter がない。仕様 §16 の起動 jitter 0〜30秒は tick の中で行い、60秒の上限に含める。

### 3. 実行環境の識別（`mcs_runtime.py` / `runtime_inspection.py`）

- `mcs_runtime.mode(cfg)` は `hermes` / `standalone` 以外を `ValueError` にする。`python_executable()` は standalone なら `<root>/venv/bin/python3`、Hermes なら `~/.hermes/hermes-agent/venv/bin/python` を返す。
- heartbeat の `runtime.mode` は `mcs_runtime.mode(cfg)` から得る。設定が不正なら仕様 §13 どおり `unknown` とし、推測しない。
- `installed.python_version` は `runtime_inspection.probe_python(exe)` を再利用できる。選択済みの実行ファイルを `-I` 付きの子プロセスで調べ、Python・SQLite・3つの SDK の版を正規表現で検証して返す。MCS や SDK は import しない。
- `macos_version`・`mcs_commit`・`loaded_commit` を得る既存関数は、今回読んだ範囲には見つからなかった。`loaded_commit` は実行中の版の証拠がなければ `null` とする（仕様 §13）。プロセスの存在だけで「反映済み」と判定しない。

### 4. 通信（`mcs_util.py` / `bounded_http.py`）

- `mcs_util.NoRedirect` と `no_proxy_opener()` が、既存の no-redirect・no-proxy 通信の部品である。
- `bounded_http.request` は、リクエストごとに別の子プロセスを起動し、送信先の allowlist・stdin 経由の資格情報・応答上限・期限の強制を備える。ただし次の理由で、R1 の HMAC 送信には **そのままでは使えない**。
  - 認証は `Authorization: Bearer` だけで、`X-SDC-*` ヘッダを送れない。
  - 本文は worker 側で `json.dumps` し直すため、署名対象の raw body のバイト列を呼出し側で固定できない。
- 選択肢は2つ。
  - (a) `bounded_http` に raw bytes と追加ヘッダの許可リストを足す。共有の core を変えるため、Jev・LLM 経路への影響確認が必要になる。
  - (b) `adapters/sdc/transport.py` に、`no_proxy_opener(NoRedirect)` と `urllib.request` を使う最小の送信処理を置く。
- **推奨は (b)**。共有 core を変えず、Connector の撤去も adapter の中で完結する。

### 5. CI gate とテストの遮断（`ci/gates.py` / `tests/conftest.py`）

- `gate_stdlib_only` は `mcs/`・`hermes_plugin/`・`adapters/`・`mcs_standalone/` の全ファイルについて、標準ライブラリかローカルモジュールの import しか許さない。Connector は標準ライブラリだけで書けば通る。
- **注意**: `gate_plugin_sandbox` は `adapters/` 配下の全ファイルに対し、`subprocess`・`socket`・`urllib`・`http`・`asyncio` 等の import と `os.environ` の参照を禁止している。例外は `_LINEWORKS_IMPORTS` のファイル単位の許可（例: `"lineworks/client.py": {"subprocess", "urllib"}`）だけである。したがって `adapters/sdc/transport.py` で `urllib` を使うには、同じ形のファイル単位の許可を1行追加する必要がある。許可を adapter 全体へ広げない（hermes-mcs の AGENTS.md）。`os.environ` も使えないので、設定は明示したファイルから読む。
- `gate_no_direct_platform_api` は `mcs/` 配下の Discord・Slack・LINE WORKS の URL とトークン名だけを検査するため、SDC の送信先は対象外である。
- `tests/conftest.py` はテスト中の `urllib.request.urlopen`・`OpenerDirector.open`・`socket.create_connection`・`socket.connect` を遮断し、`subprocess` も監視する。合成テストは送信処理（opener）を差し替えて検証し、実ネットワークへは出ない。

## 推奨する隔離実装

| 配置 | 内容 |
| --- | --- |
| `adapters/sdc/`（新設） | `transport.py`（固定の HTTPS 送信先・HMAC・`no_proxy_opener(NoRedirect)`）、`enroll.py`、`heartbeat.py`（固定の DTO）、`spool.py`、`tick.py`。すべて標準ライブラリのみ |
| `mcs/ops/mcs_cli.py` | `connect / connection / disconnect / rotate-key` の4つを追加し、runtime の固定（execv）後に委譲する |
| `mcs/ops/service_contract.py` | `SDC_LABEL` を追加し、有効時だけ両方の分岐の desired に含める |
| `deployment/launchagents/` | Connector 用の plist テンプレートを1つ追加する |
| `ci/gates.py` | `adapters/sdc/transport.py` だけに `urllib` を許可する1行 |
| `changes/<id>.json` | 利用者への影響（既定は無効、有効化手順、撤去手順）を日本語で書く |

- 設定・資格情報・sequence・spool は `~/.mcs-security/` に分離する（仕様 §15）。0700/0600、所有者と symlink の検査、atomic write と fsync を行う。今回 hermes-mcs の HEAD で `mcs-security` / `sdc` の既存参照は見つからなかったため、すべて新規になる。
- tick は同期処理だけにする（asyncio・thread・LLM は使わない）。`fcntl` による非 blocking の単独 lock を取り、重複した tick は固定の結果で終える。患者DB・Chrome profile・通知本文は開かない。

## 隔離したテスト手順

1. `git -C ~/.mcs worktree add <作業用パス> <HEAD>` で別の worktree を作る。稼働中のチェックアウトの未 commit 変更は巻き込まない。
2. pytest の入った Python を `MCS_TEST_PYTHON` に指定し、`scripts/run_tests.sh tests/adapters/sdc/ tests/ops/` を実行する。runner は `env -i` と一時 HOME で隔離する。
3. `ruff check …`（AGENTS.md と同じ範囲）、`python3 ci/gates.py`、`python3 ci/mine_gates.py --check`、`python3 scripts/development/update_readme.py --check` を実行する。
4. 合成テストで確認する主な観点:
   - 送信処理を差し替え、送信本文に hostname・path・ユーザー名・tenant_id・環境変数が含まれないこと。
   - redirect・proxy を拒否し、送信先が固定 URL だけであること。
   - token が argv・ログ・例外文へ出ないこと。
   - symlink や権限の緩い資格情報ファイルを拒否すること。
   - lock が重複した tick を固定の結果で終えること。
   - 429・503 で再登録を繰り返さないこと。
   - Connector が無効のときは desired に入らず、有効化・撤去で `retire_agents` 経由で正しく収束すること。
   - 既存の6ジョブと launchd ラベルの集合が変わらないこと（回帰）。
5. 実機での確認（launchd への導入・Keychain・実際の送信）は PR-06 の別承認とし、この手順には含めない。

## 未確認事項

- `macos_version`・`mcs_commit`・`loaded_commit` を得る既存処理が他のモジュールにあるかは、全体を探索していないため未確認。
- `mcs_standalone/` の scheduler の内部と、`mcs setup services` の実際の呼出し経路は、今回は読んでいない。
- `ci/mine_gates.py`・`ci/gates-coverage.json` の要件は読んでいない。新しいファイルにカバレッジの宣言が必要かは、実装時に確認する。
- hermes-mcs の upstream で、上記の接続点に競合する変更が進んでいるかは未確認。
