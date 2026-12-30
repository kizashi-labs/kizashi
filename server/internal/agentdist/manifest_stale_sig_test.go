package agentdist

import (
	"path/filepath"
	"strings"
	"testing"
)

// 版を上げて release.json を作り直したのに、署名が前の版のまま残っている状態。
//
// **2026-09-16 に検証環境で起きた実害そのもの。** 版を 1.4.13 → 1.4.14 に
// 上げて配布物 26 件が入れ替わり、release.json も作り直されたのに、署名は
// 前日のまま残っていた。存在しか見ていなかった検査は
// 「エージェントの配布が復旧しました」と報告し、端末側の検証は落ち続けた。
func TestNotDeliverableWhenSignatureIsForAnotherManifest(t *testing.T) {
	old := `{"version":"1.4.13"}`
	now := `{"version":"1.4.14"}`

	d := t.TempDir()
	write(t, filepath.Join(d, "release.json"), now)
	// 署名だけ前の版のもの。ファイルとしては「ある」。
	write(t, filepath.Join(d, "release.json.sig"), signFor(t, old))

	st := CheckManifest(d, "1.4.14")

	if !st.SignaturePresent {
		t.Fatal("署名ファイルは置いてあるので SignaturePresent は true のはず")
	}
	if st.SignatureValid {
		t.Fatal("別のマニフェストへの署名を有効と判定しています")
	}
	if st.Deliverable() {
		t.Fatal("**配れる判定になっています。** 端末は真正性を確認できず更新を拒否します")
	}
	if !strings.Contains(st.Reason(), "対応していません") {
		t.Errorf("理由が署名の食い違いを指していません: %q", st.Reason())
	}
}

// 署名が壊れている（base64 として読めない・切れている）場合。
func TestNotDeliverableWhenSignatureIsGarbage(t *testing.T) {
	mf := `{"version":"1.4.14"}`
	d := t.TempDir()
	write(t, filepath.Join(d, "release.json"), mf)
	write(t, filepath.Join(d, "release.json.sig"), "これは署名ではない")

	st := CheckManifest(d, "1.4.14")

	if st.SignatureValid || st.Deliverable() {
		t.Fatal("読めない署名を有効と判定しています")
	}
	if st.SignatureError == "" {
		t.Error("理由を運用者に伝えられていません（SignatureError が空）")
	}
}

// 正しい署名なら配れること（過検出していないこと）。
func TestDeliverableWhenSignatureMatchesManifest(t *testing.T) {
	mf := `{"version":"1.4.14"}`
	d := t.TempDir()
	write(t, filepath.Join(d, "release.json"), mf)
	write(t, filepath.Join(d, "release.json.sig"), signFor(t, mf))

	st := CheckManifest(d, "1.4.14")

	if !st.SignatureValid {
		t.Fatalf("正しい署名を無効と判定しています: %s", st.SignatureError)
	}
	if !st.Deliverable() {
		t.Fatalf("配れるはずが配れない判定です: %s", st.Reason())
	}
}

// マニフェストを 1 バイト変えたら署名は効かなくなること。
//
// 「署名があること」と「その内容に対する署名であること」の差を、
// 検査が実際に見分けられるかを確かめる。
func TestSignatureStopsMatchingWhenManifestChanges(t *testing.T) {
	mf := `{"version":"1.4.14","notes":"a"}`
	sig := signFor(t, mf)

	d := t.TempDir()
	write(t, filepath.Join(d, "release.json"), mf)
	write(t, filepath.Join(d, "release.json.sig"), sig)
	if st := CheckManifest(d, "1.4.14"); !st.SignatureValid {
		t.Fatalf("前提が崩れています（元の組み合わせが通らない）: %s", st.SignatureError)
	}

	// notes を 1 文字だけ変える。版もハッシュも変わらない。
	write(t, filepath.Join(d, "release.json"), `{"version":"1.4.14","notes":"b"}`)

	st := CheckManifest(d, "1.4.14")
	if st.SignatureValid {
		t.Fatal("中身が変わったのに署名が有効なままです")
	}
	if st.Deliverable() {
		t.Fatal("配れる判定のままです")
	}
}
