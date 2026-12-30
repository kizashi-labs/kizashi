package updater

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestNewFieldsStayOmitEmpty は **`omitempty` が外れたら落ちます。**
//
// 端末側は `fetchSignedManifest` で `DisallowUnknownFields()` を使い、未知の
// 項目を持つマニフェストを拒否します。これは意図した安全側の設計です。
//
// ★その裏返しとして、**サーバが常に出す項目を足すと、その変更より古い
// エージェントは 1 台残らず更新できなくなります。** しかも更新の経路が
// これ自身なので、**新しいエージェントを配ることもできません** —— 一度
// 拒否させたら、端末に手で入り直すまで戻せません。
//
// `omitempty` が付いていれば、値を入れないかぎり出力に現れず、release.json の
// バイト列は今までと 1 バイトも変わりません。**付いていることが、この設計の
// 安全弁です。**
//
// 対象は「既定では出さない」項目だけ。`version` や `artifacts` のように常に
// 出るものは、そもそも古い端末も知っているので含めません。
func TestNewFieldsStayOmitEmpty(t *testing.T) {
	mustOmitEmpty := map[string]string{
		"AllowDowngrade":    "降格許可。通常のリリースでは出さない",
		"DowngradeNotAfter": "降格許可の期限。同上",
		"SignedBy":          "署名者。--by を付けたときだけ出る。古い端末はこれを読めない",
		"SignedAt":          "署名時刻。同上",
	}

	rt := reflect.TypeOf(ReleaseManifest{})
	seen := map[string]bool{}
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		why, want := mustOmitEmpty[f.Name]
		if !want {
			continue
		}
		seen[f.Name] = true
		tag := f.Tag.Get("json")
		if !strings.Contains(tag, ",omitempty") {
			t.Errorf("%s の json タグに omitempty がありません（tag=%q）。\n"+
				"  %s\n"+
				"  **これを外すと、この変更より古いエージェントが 1 台残らず更新できなくなります。**\n"+
				"  端末側は DisallowUnknownFields で未知の項目を拒み、更新の経路がこれ自身なので、\n"+
				"  新しいエージェントを配ることもできません。", f.Name, tag, why)
		}
	}
	for name := range mustOmitEmpty {
		if !seen[name] {
			t.Errorf("%s が構造体にありません。改名・削除したなら、この一覧も直してください", name)
		}
	}
}

// TestManifestWithoutSignerIsByteIdentical は、署名者を入れないかぎり
// **出力のバイト列が変わらない**ことを確かめます。
//
// 上の検査はタグを見るだけなので、「omitempty は付いているが値が常に入る」
// という壊れ方を見ません。ここは実際に符号化して見ます。
func TestManifestWithoutSignerIsByteIdentical(t *testing.T) {
	m := ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Version:       "1.2.3",
		CreatedAt:     time.Date(2026, 9, 24, 0, 0, 0, 0, time.UTC),
		Artifacts:     []ReleaseArtifact{{Filename: "a", Binary: "agent", Platform: "linux", Arch: "amd64", SHA256: "x"}},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("符号化できません: %v", err)
	}
	for _, key := range []string{"signed_by", "signed_at", "allow_downgrade", "downgrade_not_after"} {
		if strings.Contains(string(raw), key) {
			t.Errorf("値を入れていないのに %q が出力に現れました: %s\n"+
				"  古いエージェントはこれを拒否します", key, raw)
		}
	}
}

// TestOldAgentRejectsSignerFields は、**古い端末での倒れ方**を再現します。
//
// 「古いエージェント」= この項目を知らないデコーダ。実際の拒否は
// `fetchSignedManifest` の `DisallowUnknownFields()` で起きるので、同じ設定で
// 署名者つきのマニフェストを読ませ、**確かに拒否されること**を見ます。
//
// これは直すべき不具合ではなく、**移行の手順が要ることの証拠**です。
// この検査が緑のうちは、`--by` を既定で付けてはいけません。
func TestOldAgentRejectsSignerFields(t *testing.T) {
	// 古い端末が知っている項目だけを持つ型（signed_by / signed_at は無い）。
	type oldManifest struct {
		SchemaVersion     int               `json:"schema_version"`
		Version           string            `json:"version"`
		CreatedAt         time.Time         `json:"created_at"`
		Notes             string            `json:"notes,omitempty"`
		Artifacts         []ReleaseArtifact `json:"artifacts"`
		AllowDowngrade    bool              `json:"allow_downgrade,omitempty"`
		DowngradeNotAfter *time.Time        `json:"downgrade_not_after,omitempty"`
	}

	now := time.Date(2026, 9, 24, 0, 0, 0, 0, time.UTC)
	withSigner := ReleaseManifest{
		SchemaVersion: ReleaseManifestSchemaVersion,
		Version:       "1.2.3",
		CreatedAt:     now,
		Artifacts:     []ReleaseArtifact{{Filename: "a", Binary: "agent", Platform: "linux", Arch: "amd64", SHA256: "x"}},
		SignedBy:      "hiroki",
		SignedAt:      &now,
	}
	raw, err := json.Marshal(withSigner)
	if err != nil {
		t.Fatalf("符号化できません: %v", err)
	}

	var old oldManifest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&old); err == nil {
		t.Fatal("古い端末が署名者つきマニフェストを受け入れました。" +
			"DisallowUnknownFields が効いていないか、この検査の前提が古くなっています")
	}

	// 署名者を入れなければ、古い端末でも読めること（移行の前提）。
	withSigner.SignedBy = ""
	withSigner.SignedAt = nil
	raw, err = json.Marshal(withSigner)
	if err != nil {
		t.Fatalf("符号化できません: %v", err)
	}
	dec = json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&old); err != nil {
		t.Fatalf("署名者を入れていないのに古い端末が拒否しました: %v\n"+
			"  **この状態で配ると、既存の端末が全部更新できなくなります**", err)
	}
}
