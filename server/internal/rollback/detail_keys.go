package rollback

// **公開版（Kizashi）は、このパッケージからこのファイルだけを同梱する**
// （scripts/public-snapshot/EXCLUDE.txt の `!` 行）。ロールバックの実行は
// 公開版に無いが、ACK を受ける ingestion（rollback_ack.go）がこの 2 つの
// キーを読むので、キーの定義だけは要る。ここに他の型や関数を持ち込むと、
// 公開版の server がビルドできなくなる。

// details keys read back by ingestion.applyCommandAcks to close the journal.
//
// **この 2 つのキーが、ACK から台帳へ戻る唯一の道です。** 名前を変えるなら
// 両側を同時に変えること（server/internal/ingestion/rollback_ack.go）。
const (
	DetailIncidentID = "rollback_incident_id"
	DetailPath       = "rollback_path"
)
