package rulebundle

// PublishState は「いま DB にあるルール」と「最後に公開したバンドル」の差。
//
// **配られていないものを配られたように見せない**ために要る。これが
// 台帳 P4-21 の芯で、画面は「未公開の変更が N 件あります」を出す。
//
// Published が空なのは「一度も公開していない」。Current と同じなら
// 「公開済み・差分なし」。違えば「未公開の変更がある」。
type PublishState struct {
	// Current は DB の中身から組んだ版。
	Current string `json:"current_version"`
	// Published は最後に公開した版。未公開なら "".
	Published string `json:"published_version"`
	// RuleCount は Current に入っているルールの本数。
	RuleCount int `json:"rule_count"`
}

// HasUnpublishedChanges reports whether operators edited rules that endpoints
// cannot see yet.
//
// **一度も公開していない状態も「未公開の変更あり」に数える。** ルールが
// 0 本で、**公開した一式も無い**ときだけは false にする —— 配るものが
// 無いのに「未公開あり」と出し続けると、出し続けること自体が無視される。
//
// ★**公開した一式があるなら、0 本でも false にしない。** 公開した後に全部
// 無効にした状態で、端末はまだ前の一式で動いている（0 本の一式は端末が
// 受け取らない）。ここで false にすると画面が「公開済み・差分なし」と言う
// （#2286 のレビュー）。
func (s PublishState) HasUnpublishedChanges() bool {
	if s.RuleCount == 0 && s.Published == "" {
		return false
	}
	return s.Current != s.Published
}
