# MCSと中央APIの隔離接続試験

`test/run_mcs_interop.py` は、指定したMCS checkoutのConnector・Store・Transportと、CSDCの中央Workerを接続して試験する。MCSの製品コードは変更せず、runnerに列挙したPythonファイルだけを一時ディレクトリへコピーする。CSDCには製品コードのコピーを保存しない。

## 実行条件

Dockerの接続先はローカルのUnix socketに限る。次の固定imageを事前に取得する。試験runnerはimageを取得せず、`--pull=never` を使う。

```sh
docker pull node:22.16.0-bookworm-slim@sha256:048ed02c5fd52e86fda6fbd2f6a76cf0d4492fd6c6fee9e2c463ed5108da0e34
docker pull python@sha256:882260454858956659f2dda9203ede3fae97ab6c9f7a0db7765863f351d91bae
```

Python imageはLinux arm64のPython 3.14.10である。別のCPUやruntimeの確認へ、この結果を流用しない。中央は既存の隔離runnerと同じNode.js 22.16.0を使う。

このタブの実行担当を決め、同じ試験を並行実行せずにCSDCのルートで実行する。旧Herdrの実行枠・使用量による配分は使わない。

```sh
python3 test/run_mcs_interop.py --mcs-checkout /path/to/mcs-checkout
```

MCSの選択ファイルとCSDCの選択sourceは、実行前後のSHA-256が一致した場合だけ成功になる。checkout全体のHEADやclean状態を保証する試験ではない。MCS側を変更した場合は、その候補を固定して再実行する。

## 通信と隔離

2つのcontainerをネットワークなし・読取り専用・非rootで起動する。それぞれの上限はメモリー256 MiB、CPU 1個、PID 32個、CPU時間45秒、`/tmp` 32 MiBとし、通常のDocker操作と通信には共通の90秒期限を設ける。終了時のcontainer削除は別の期限で行う。呼出元の環境変数・設定・実DB・ログ・Keychainは渡さない。

実MCSのTransportが作ったHTTP requestのURL・header・bodyを、標準入出力のJSON行で中央Workerへ渡す。中央はそのbodyと署名を検証し、実際の応答を同じ経路でTransportへ返す。署名の作り直しや成功応答の置換はしない。物理HTTP接続だけをこの経路に置き換える。

選択sourceは祖先ディレクトリを含めてsymlinkを辿らず、同じfile descriptorからサイズを制限して読む。複数hard link、読取り中の変更、選択ファイルの実行前後の不一致は拒否する。

## 試験する動作

1. 中央Consoleでの合成端末登録、MCSの明示同意、中央の承認、確認応答による有効化。同意前はheartbeatを送らない。
2. Pythonで署名したheartbeatの受信と観測値の保存。初回は時計未確認のため観測値を採用せず、中央時刻を学習した後の正常なheartbeatで保存する。
3. 同意済みtelemetryの11固定sectionを実MCSのcollectorとsenderが組み立て、署名付きで中央へ送り、中央が受理・保存・正規化する。送信側のoutboxが空になることと、合成canaryが中央へ出ないことを確認する。
4. 中央の保存後に応答を失った場合、同じ保留イベントを再送し、受信記録を重複させない。
5. 中央の保存を失敗させた場合、記録を残さず保留イベントを維持し、次の送信で回復する。
6. 署名を壊した場合、認証拒否後に送信を停止し、明示再開まで追加送信しない。
7. 明示切断によって中央の端末を停止し、その後のheartbeatを送らない。

## 結果と対象外

結果は `test-results/mcs-interop/result.json` に保存する。成功には7項目の完了、選択sourceの不変、両containerの正常終了と削除を必要とする。標準出力には結果の要約だけを出し、通信全文を保存しない。stderrは合成試験の診断用に保存する。

この試験はself登録と合成データだけを使う。TLS・実HTTP、CLI、macOS、顧客用Keychain、実サービス、診断収集の呼出元、遠隔修正やHermesの再起動は確認しない。それぞれの製品実装と実行条件は[不足と実装計画](../design/mcs-connection-completion.md)で追跡する。
