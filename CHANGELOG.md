# Changelog

このプロジェクトの主要な変更を記録します。
形式は [Keep a Changelog](https://keepachangelog.com/ja/1.1.0/) に、
バージョニングは [Semantic Versioning](https://semver.org/lang/ja/) に従います。

## [Unreleased]

### 0.1.0 から更新するときに必要な作業

そのまま `docker compose up -d` すると起動しないか、端末やブラウザがつながらなくなる
変更があります。**先に DB のバックアップを取ってください。**

1. `.env` に次の 4 つを足します（必須）。それぞれ別の値で、英数字だけ、先頭は英字に
   します（例: `echo "n$(openssl rand -hex 32)"`）。無いと起動しません

   `NATS_API_PASSWORD` / `NATS_INGESTION_PASSWORD` / `NATS_DETECTION_PASSWORD` /
   `NATS_CLUSTER_PASSWORD`
2. API（8080）・コンソール（3000）・PostgreSQL・NATS・Prometheus・Grafana は、
   サーバ自身（`127.0.0.1`）からしかつながらなくなりました。逆プロキシを置かずに、
   ほかのホストの端末やブラウザから使っていた場合は、`.env` に `API_BIND=0.0.0.0` /
   `FRONTEND_BIND=0.0.0.0` を足します
3. `.env` に `NVD_LOOKUP_ENABLED=true` があれば `false` にします。これまでは書いても
   効いていませんでしたが、この版からは効き、端末のソフトウェア名を NVD へ送ります
4. `docker compose up -d --build --remove-orphans` を実行します

`INGESTION_TLS_ENABLED` を書いていない環境では、端末との通信は平文のまま続きます。
次のメジャー版ではこの互換を外すので、mTLS への移行を進めてください。

### 修正

- 検知エンジンを 1 台で動かすようにしました。2 台で動かすと同じ端末のイベントが
  2 台に分かれ、回数や順序で見る検知が見逃していました。更新の後に
  `docker compose up -d --remove-orphans` を実行すると、2 台目のコンテナが消えます
- 署名済みルールの配布（`GET /api/v1/agents/:id/rules`）を繋ぎました。置き場に
  ルールを置いても端末へ届いていませんでした
- 使用状況の端末の台数に、削除した端末を含めないようにしました
- 検知エンジンが送る通知のリンクに `FRONTEND_URL` を使うようにしました

## [0.1.0]

初回公開。

### 含まれるもの

- **エージェント** — Linux (eBPF CO-RE)、Windows (ETW)、macOS (ESF / プロセスポーリング)。
  ウォッチドッグによる自動復旧、オフライン時のイベントリングバッファ、mTLS gRPC 送信
- **検知** — ビルトイン Sigma ルール、DB 上の Sigma ルール、状態を持つ振る舞い検知
  （ポートスキャン、DNS トンネリング、ビーコン、認証情報アクセス、横展開、
  ランサムウェアのファイル操作バースト、キルチェーン相関）、YARA（純 Go 実装）、
  IOC 照合、Isolation Forest による異常検知、プロセス系譜分析
- **相関** — MITRE ATT&CK の戦術と時間窓に基づくアラートのインシデント化
- **対応** — ネットワーク隔離、ファイル検疫、プロセス停止、プレイブック、ライブレスポンス
- **コンソール** — Next.js 14 による SOC 画面（アラート、インシデント、エンドポイント、
  脅威ハンティング、ルール管理ほか）
- **SDK** — Python / TypeScript の API クライアント

### 既知の制約

- Windows カーネルドライバ (`agent/driver/windows/prevention/`) と Linux eBPF LSM フック
  は**未検証の PoC**であり、製品ビルドに結線されていません。実運用環境に投入しないでください
- macOS の Endpoint Security Framework サポートには Apple のエンタイトルメント申請が必要です
- `docs/` の大半とコンソールの表示文言は日本語です
