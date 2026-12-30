package middleware

// Preset は実際に適用されているレート制限 1 件です。
//
// ★**この一覧は「設定」ではありません。** レート制限はルート登録時に
// 数値を直接渡すハードコードで、設定テーブルも動的な再読み込みもありません。
// 画面はこれを**読み取り専用**で見せます。
//
// かつて画面はレート制限ルールの CRUD を試みていましたが、
// `/api/v1/admin/rate-limits` はどこにも登録されておらず、押しても
// 404 でした。**「設定できるのに効かない」を作らないよう、いまある姿を
// そのまま見せます。**
type Preset struct {
	Name string `json:"name"`
	// Scope はどこに掛かるか。
	Scope string `json:"scope"`
	// Burst は一度に許す連続リクエスト数（トークンバケットの容量）。
	Burst float64 `json:"burst"`
	// RefillPerSec は毎秒補充されるトークン数 = 定常状態で許す毎秒リクエスト数。
	RefillPerSec float64 `json:"refill_per_sec"`
	Description  string  `json:"description"`
}

// Presets は適用中のレート制限を返します。
//
// **値は上の各 *RateLimit() 関数と同じ場所から来ていなければ意味がありません。**
// 写しを置くと、片方だけ変わって画面が嘘をつきます。ここでは定数を 1 か所に
// まとめ、ミドルウェア側がそれを使う形にしています。
func Presets() []Preset {
	return []Preset{
		{
			Name:         "strict",
			Scope:        "/api/v1/auth/* （ログイン・パスワードリセット・MFA）",
			Burst:        strictBurst,
			RefillPerSec: strictRefill,
			Description:  "認証まわり。総当たりを抑えるため最も厳しい",
		},
		{
			Name:         "api",
			Scope:        "/api/v1/* （認証後の一般 API）",
			Burst:        apiBurst,
			RefillPerSec: apiRefill,
			Description:  "コンソールの通常操作",
		},
		{
			Name:         "heavy",
			Scope:        "エクスポート・レポート生成・フォレンジック収集",
			Burst:        heavyBurst,
			RefillPerSec: heavyRefill,
			Description:  "CPU/IO を食う操作。1 分に 1 回まで",
		},
		{
			Name:         "live_response",
			Scope:        "ライブレスポンスのコマンド投入",
			Burst:        liveResponseBurst,
			RefillPerSec: liveResponseRefill,
			Description:  "端末へのコマンド殺到を防ぐ",
		},
		{
			Name:         "bulk_write",
			Scope:        "一括更新（アラート・隔離・タグ）",
			Burst:        bulkWriteBurst,
			RefillPerSec: bulkWriteRefill,
			Description:  "まとめ書きの流量",
		},
	}
}
