package agentdist

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/license"
)

// ─── 署名はテスト用の使い捨て鍵で本物を作る ───────────────────────────────
//
// **ここを固定文字列（"SIG"）にしてはいけません。** そうすると「ファイルが
// 置いてある」ことしか確かめられず、**版を上げて release.json だけ作り直し、
// 署名が前の版のまま残っている**状態を検査が素通りします。2026-09-16 に
// 検証環境でまさにそれが起き、CheckManifest は「配布が復旧しました」と
// 報告しました（端末側の検証は落ち続け、更新は 1 台も届いていない）。
var testSignKey *ecdsa.PrivateKey

func useTestSigningKey(t *testing.T) {
	t.Helper()
	if testSignKey == nil {
		k, err := license.GenerateKeyPair()
		if err != nil {
			t.Fatalf("テスト鍵を作れません: %v", err)
		}
		testSignKey = k
	}
	prev := manifestVerify
	manifestVerify = func(payload []byte, sigB64 string) error {
		return license.VerifyDetachedWith(&testSignKey.PublicKey, payload, sigB64)
	}
	t.Cleanup(func() { manifestVerify = prev })
}

// signFor は payload に対する本物の分離署名を返す。
func signFor(t *testing.T, payload string) string {
	t.Helper()
	useTestSigningKey(t)
	sig, err := license.SignDetached(testSignKey, []byte(payload))
	if err != nil {
		t.Fatalf("署名できません: %v", err)
	}
	return sig
}

func manifestDir(t *testing.T, manifest, sig string) string {
	t.Helper()
	d := t.TempDir()
	if manifest != "" {
		write(t, filepath.Join(d, "release.json"), manifest)
	}
	if sig != "" {
		write(t, filepath.Join(d, "release.json.sig"), sig)
	}
	return d
}

// 署名が揃っていれば「配れる」と判断すること。
func TestDeliverableWhenSignedAndVersionsAgree(t *testing.T) {
	d := manifestDir(t, `{"version":"1.4.0"}`, signFor(t, `{"version":"1.4.0"}`))
	st := CheckManifest(d, "1.4.0")
	if !st.Deliverable() {
		t.Errorf("配れるはずが配れない判定です: %s", st.Reason())
	}
}

// 署名が無ければ配れないこと。**これが実際に起きていた状態です。**
func TestNotDeliverableWithoutSignature(t *testing.T) {
	d := manifestDir(t, `{"version":"1.4.0"}`, "")
	st := CheckManifest(d, "1.4.0")
	if st.Deliverable() {
		t.Fatal("署名が無いのに配れる判定です")
	}
	if !strings.Contains(st.Reason(), "release.json.sig") {
		t.Errorf("理由が署名の欠落を指していません: %q", st.Reason())
	}
}

// マニフェストごと無い場合（署名運用を始める前）。
func TestNotDeliverableWithoutManifest(t *testing.T) {
	st := CheckManifest(t.TempDir(), "1.4.0")
	if st.Deliverable() {
		t.Fatal("マニフェストが無いのに配れる判定です")
	}
	if !strings.Contains(st.Reason(), "release.json") {
		t.Errorf("理由がマニフェストの欠落を指していません: %q", st.Reason())
	}
}

// **版を上げたのに署名し直していない場合。**
//
// いちばん気づきにくい形です。ファイルは 2 つとも揃っていて、外形上は
// 正常に見えます。エージェント側では「広告された版が署名済みマニフェストの
// 版と一致しません」で止まります。
func TestNotDeliverableWhenVersionsDisagree(t *testing.T) {
	d := manifestDir(t, `{"version":"1.3.9"}`, signFor(t, `{"version":"1.3.9"}`))
	st := CheckManifest(d, "1.4.0")
	if st.Deliverable() {
		t.Fatal("版がずれているのに配れる判定です")
	}
	if !strings.Contains(st.Reason(), "1.4.0") || !strings.Contains(st.Reason(), "1.3.9") {
		t.Errorf("理由が両方の版を示していません: %q", st.Reason())
	}
}

// 提示する版が空なら配れないこと（VERSION 未刻印）。
func TestNotDeliverableWhenNothingAdvertised(t *testing.T) {
	d := manifestDir(t, `{"version":"1.4.0"}`, signFor(t, `{"version":"1.4.0"}`))
	if CheckManifest(d, "").Deliverable() {
		t.Error("提示する版が空なのに配れる判定です")
	}
}

// 配布ディレクトリにテスト成果物が紛れていないこと。
//
// **`downloads/` は公開されます。** カバレッジレポートは配布物ではなく、
// 内部のファイル構成をそのまま外へ出します。git 追跡されていたため
// `.gitignore` の `downloads/` も効いていませんでした（追跡済みには効かない）。
func TestNoTestArtifactsInDownloadsDir(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "downloads")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("downloads/ を読めません: %v", err)
	}
	banned := []string{"coverage.", ".out", ".html", ".log", ".prof"}
	checked := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		checked++
		n := strings.ToLower(e.Name())
		for _, b := range banned {
			if strings.Contains(n, b) {
				t.Errorf("配布ディレクトリに %s があります。"+
					"**downloads/ は公開されます** —— 配布物以外は置かないでください", e.Name())
				break
			}
		}
	}
	if checked == 0 {
		t.Skip("downloads/ が空です")
	}
}

// マニフェストが約束したハッシュと実体が一致すること。
//
// **版の一致だけでは足りません。** 同じ版のまま作り直すと（サーバ側の修正を
// 配るときは普通に起きます）、バイナリは変わるのに版は変わりません。版だけを
// 見る検査は「確認しました」と言い、**エージェントはハッシュ不一致で更新を
// 拒否します** —— 運用者からは、また「配れているのに誰も更新できない」状態に
// 見えます。2026-09-01、この検査自身がその食い違いを持っていました。
func TestNotDeliverableWhenArtifactHashDiffers(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "edr-agent-linux-amd64"), "NEW-BUILD")
	// 別の中身のハッシュを載せます（＝同じ版で作り直した状態）。
	stale := sha256Hex("OLD-BUILD")
	mf := `{"version":"1.4.2","artifacts":[{"filename":"edr-agent-linux-amd64","sha256":"` + stale + `"}]}`
	write(t, filepath.Join(d, "release.json"), mf)
	write(t, filepath.Join(d, "release.json.sig"), signFor(t, mf))

	st := CheckManifest(d, "1.4.2")
	if st.Deliverable() {
		t.Fatal("ハッシュが食い違うのに配れる判定です。**エージェントは拒否します**")
	}
	if !strings.Contains(st.Reason(), "edr-agent-linux-amd64") {
		t.Errorf("理由が食い違った配布物を名指ししていません: %q", st.Reason())
	}
}

// マニフェストに載っているのに置かれていない配布物を検出すること。
func TestNotDeliverableWhenArtifactMissing(t *testing.T) {
	d := t.TempDir()
	mf := `{"version":"1.4.2","artifacts":[{"filename":"edr-agent-darwin-arm64-esf","sha256":"` + sha256Hex("x") + `"}]}`
	write(t, filepath.Join(d, "release.json"), mf)
	write(t, filepath.Join(d, "release.json.sig"), signFor(t, mf))

	st := CheckManifest(d, "1.4.2")
	if st.Deliverable() {
		t.Fatal("配布物が無いのに配れる判定です")
	}
	if !strings.Contains(st.Reason(), "esf") {
		t.Errorf("理由が欠落した配布物を名指ししていません: %q", st.Reason())
	}
}

// ハッシュが揃っていれば配れること（過検出していないこと）。
func TestDeliverableWhenHashesMatch(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "edr-agent-linux-amd64"), "BUILD")
	mf := `{"version":"1.4.2","artifacts":[{"filename":"edr-agent-linux-amd64","sha256":"` + sha256Hex("BUILD") + `"}]}`
	write(t, filepath.Join(d, "release.json"), mf)
	write(t, filepath.Join(d, "release.json.sig"), signFor(t, mf))

	if st := CheckManifest(d, "1.4.2"); !st.Deliverable() {
		t.Errorf("揃っているのに配れない判定です: %s", st.Reason())
	}
}

func sha256Hex(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

// 降格許可の窓が開いていることを、運用者が見える形で拾うこと。
//
// **開けたまま閉じ忘れるのがいちばん悪い。** 窓が開いている間は、その版までの
// 巻き戻しが通る（台帳 P1-9 残1）。
func TestAnOpenDowngradeWindowIsReported(t *testing.T) {
	// 期限は「今から先」に取る。固定の日付（以前は 2026-09-30T00:00:00Z）を書くと、
	// その日を過ぎた瞬間に窓が失効扱いになり、この試験は誰の変更とも関係なく落ちる。
	notAfter := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	mf := `{"version":"1.4.2","allow_downgrade":true,"downgrade_not_after":"` + notAfter.Format(time.RFC3339) + `"}`
	d := manifestDir(t, mf, signFor(t, mf))
	st := CheckManifest(d, "1.4.2")
	if st.DowngradeAllowedUntil == nil {
		t.Fatal("降格許可が開いているのに拾えていない")
	}
	if got := st.DowngradeAllowedUntil.UTC(); !got.Equal(notAfter) {
		t.Errorf("失効時刻が違う: %s (want %s)", got, notAfter)
	}
	// 窓が開いていること自体は「配れない」ではない。判断を混ぜない。
	if !st.Deliverable() {
		t.Errorf("降格許可の有無で配布可否を変えてはいけない: %s", st.Reason())
	}
}

// 普通のマニフェストでは窓は開いていない（＝画面に警告を出さない）。
func TestANormalManifestReportsNoDowngradeWindow(t *testing.T) {
	const mf = `{"version":"1.4.13"}`
	d := manifestDir(t, mf, signFor(t, mf))
	if st := CheckManifest(d, "1.4.13"); st.DowngradeAllowedUntil != nil {
		t.Fatalf("開いていない窓を開いていると言っている: %v", st.DowngradeAllowedUntil)
	}
}

// **失効した窓は「開いている」と言わない。** 端末は期限切れの許可を拒否するので、
// 出し続けると画面だけが永久に警告を出し、本当に開いているときの警告が効かなくなる。
func TestAnExpiredDowngradeWindowIsNotReportedAsOpen(t *testing.T) {
	const mf = `{"version":"1.4.2","allow_downgrade":true,"downgrade_not_after":"2020-01-01T00:00:00Z"}`
	d := manifestDir(t, mf, signFor(t, mf))
	if st := CheckManifest(d, "1.4.2"); st.DowngradeAllowedUntil != nil {
		t.Fatalf("失効した窓を開いていると言っている: %v", st.DowngradeAllowedUntil)
	}
}

// allow_downgrade だけで期限が無いものは、端末が受け付けない（＝窓ではない）。
func TestAPermissionWithoutAnExpiryIsNotReportedAsAWindow(t *testing.T) {
	const mf = `{"version":"1.4.2","allow_downgrade":true}`
	d := manifestDir(t, mf, signFor(t, mf))
	if st := CheckManifest(d, "1.4.2"); st.DowngradeAllowedUntil != nil {
		t.Fatal("期限のない許可を窓として報告している。端末はこれを拒否する")
	}
}

// ★ 署名者が空でも配れること。**ここを締めると既存の配布が止まります。**
//
// 2026-09-26 に「新規の署名は --by 必須、既にある空欄は許容」と決めました
// （releasegen の requireSigner が書き込み側を締めます）。読み取り側で
// SignedBy を要求すると、**過去に署名したマニフェストが一斉に配布不能**になり、
// 全端末の自動更新が止まります。署名し直しは求めない方針なので、
// この検査でそれを固定します。
func TestAnEmptySignerIsStillDeliverable(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "edr-agent-linux-amd64"), "BUILD")
	// signed_by / signed_at を持たない、古い手順で作られた一覧。
	mf := `{"version":"1.4.2","artifacts":[{"filename":"edr-agent-linux-amd64","sha256":"` + sha256Hex("BUILD") + `"}]}`
	write(t, filepath.Join(d, "release.json"), mf)
	write(t, filepath.Join(d, "release.json.sig"), signFor(t, mf))

	st := CheckManifest(d, "1.4.2")
	if st.SignedBy != "" {
		t.Fatalf("前提が壊れています。署名者が入っています: %q", st.SignedBy)
	}
	if !st.Deliverable() {
		t.Errorf("署名者が空なだけで配れない判定です: %s", st.Reason())
	}
	if st.Cause() != FaultNone {
		t.Errorf("原因が付いています: %s", st.Cause())
	}
}
