package config

import (
	"os"
	"strings"
)

// IngestionTLSUnset は、`.env` に INGESTION_TLS_ENABLED が無いときに compose が
// 渡す値（`${INGESTION_TLS_ENABLED:-legacy-unset}`）。
//
// **これは「設定していない既存の配備」を表す印で、運用者が書く値ではない。**
// 台帳 P1-13: 新しい配備の既定は mTLS にしたが、`.env` に値の無い既存の配備
// （以前の `.env.example` はこの行をコメントアウトしていた）は、版を上げただけで
// mTLS に切り替わると**全端末が切れる**（端末側に CA が無いので平文で掛けに来る）。
// そこで compose は「書かれていない」をこの印で区別して渡し、受け取った側は
// 警告を出して平文を続ける。
//
// compose の外（変数そのものが無い）は従来どおりコードの既定 = mTLS。
// 空文字（compose の外で `TLS_ENABLED=` と書いた）も同じく mTLS に倒す ——
// 「書き忘れ」を平文にしないため。
const IngestionTLSUnset = "legacy-unset"

// IngestionTLSMode は取り込み口（9091）の TLS の決まり方。
type IngestionTLSMode int

const (
	// IngestionTLSOn — mTLS。明示の true か、compose の外で値が無いとき。
	IngestionTLSOn IngestionTLSMode = iota
	// IngestionTLSOffExplicit — 運用者が false を書いた。平文。
	IngestionTLSOffExplicit
	// IngestionTLSOffLegacyUnset — `.env` に値が無い既存の配備。互換のため平文。
	IngestionTLSOffLegacyUnset
)

// Enabled は mTLS で動かすかを返す。
func (m IngestionTLSMode) Enabled() bool { return m == IngestionTLSOn }

// String はログ用の短い名前。
func (m IngestionTLSMode) String() string {
	switch m {
	case IngestionTLSOn:
		return "mtls"
	case IngestionTLSOffExplicit:
		return "plaintext_explicit"
	case IngestionTLSOffLegacyUnset:
		return "plaintext_legacy_unset"
	}
	return "unknown"
}

// IngestionTLS は取り込み口の TLS の設定を読む。ingestion（TLS_ENABLED）と
// api（INGESTION_TLS_ENABLED。配るインストーラに CA を入れるか）が**同じ読み方を
// する**こと —— ずれると、api が平文のインストーラを配り、その端末は mTLS の
// 取り込み口に繋がらない。
//
//	値が無い／空           mTLS（コードの既定）
//	legacy-unset           平文（compose が「.env に書かれていない」を渡した）
//	true / 1 / yes / on    mTLS
//	false / 0 / no / off   平文（明示）
//	それ以外               エラー（起動を止める）
func IngestionTLS(name string) (IngestionTLSMode, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if strings.EqualFold(v, IngestionTLSUnset) {
		return IngestionTLSOffLegacyUnset, nil
	}
	on, err := Bool(name, true)
	if err != nil {
		return IngestionTLSOn, err
	}
	if on {
		return IngestionTLSOn, nil
	}
	return IngestionTLSOffExplicit, nil
}
