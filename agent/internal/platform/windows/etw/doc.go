// Package etw is an in-house ETW (Event Tracing for Windows) real-time
// consumer, built directly on the documented Win32 tracing API.
//
// # なぜ自前実装なのか
//
// 以前は github.com/0xrawsec/golang-etw を使っていた。機能上の不満はなかったが、
// このライブラリは GPLv3 であり、静的リンクされた Windows エージェントを顧客の
// 端末に配布する以上、受領者に対してバイナリ全体のソース開示義務が生じる。
// 製品の配布形態と両立しないため、受信層だけを差し替えた。
//
// 実装は Microsoft が公開している API 仕様のみに基づく。GPL 実装のソースを
// 読んで移植する形は取っていない（それをすると成果物が派生物になり、
// 差し替えた意味がなくなるため）。公開 API は以下:
//
//	StartTraceW / ControlTraceW / EnableTraceEx2   セッションの開始・停止・プロバイダ有効化
//	OpenTraceW / ProcessTrace / CloseTrace         リアルタイム消費
//	TdhGetEventInformation / TdhFormatProperty     イベントのスキーマ解決と値の文字列化
//
// # 提供する API
//
// 呼び出し側（internal/platform/windows の各コレクタ）が使っていた形をそのまま
// 保っているので、差し替えは import 行だけで済む。
//
//	session := etw.NewRealTimeSession("name")
//	prov, _ := etw.ParseProvider("{guid}")
//	prov.MatchAnyKeyword = ...
//	session.EnableProvider(prov)
//
//	consumer := etw.NewRealTimeConsumer(ctx).FromSessions(session)
//	consumer.EventCallback = func(e *etw.Event) error { ... }
//	consumer.Start()
//	...
//	consumer.Stop()
//	session.Stop()
//
// # 制約
//
//   - リアルタイム消費のみ。.etl ファイルの再生は実装していない（使っていない）。
//   - 64bit 前提。構造体レイアウトは amd64 / arm64 で共通だが、32bit では
//     ポインタ幅が変わるため正しくない。エージェントの Windows ビルドは
//     amd64 / arm64 のみ。
//   - NT Kernel Logger セッションはマシンに 1 つしか存在できない（OS の制約）。
//     既存セッションがある場合は停止してから張り直す。
package etw
