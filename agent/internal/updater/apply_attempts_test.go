package updater

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestApplyStopsRepeatingTheSameVersion は、**端末が更新の適用を無限に
// 繰り返さないこと**を守る検査。
//
// 適用は「新しいバイナリを置いて、自分は終了して、ウォッチドッグに入れ替えて
// もらう」形なので、**入れ替えが失敗する環境では終わりません**:
//
//	適用 → 終了 → 入れ替え失敗 → 旧版で再起動 → 30 秒後にまた適用
//
// 2026-09-08 に検証端末で実測し、33 秒周期で回り続けていました。原因の
// EXDEV は cmd/watchdog 側で直しましたが、**入れ替えが失敗する理由は
// それだけとは限りません。** 端末が再起動を続ける方が、更新が入らないことより
// 重い障害なので、更新側でも打ち切ります。
//
// ★サーバから見ると、この状態は「更新を提示している」だけに見えます。
// 回り続けていることは端末のログにしか出ません。
func TestApplyStopsRepeatingTheSameVersion(t *testing.T) {
	dataDir := t.TempDir()
	u := New("http://127.0.0.1:1", "agent-1", "1.4.10", dataDir)

	// 上限まで試した記録を置く。
	writeAttempts(t, dataDir, "1.4.11", maxApplyAttempts)

	err := u.Apply(context.Background(), &UpdateInfo{Version: "1.4.11"})
	if err == nil {
		t.Fatal("上限を超えても適用しようとしています")
	}
	if !strings.Contains(err.Error(), "1.4.11") ||
		!strings.Contains(err.Error(), "入れ替えが失敗") {
		t.Errorf("理由が分かる文言になっていません: %v", err)
	}
	// **ネットワークに触れていないこと。** 触っていれば「マニフェストを
	// 取得できません」系の別の失敗になる。回り続ける端末が毎回ダウンロード
	// するのを止めるのが、この歯止めの目的でもある。
	if strings.Contains(err.Error(), "真正性") {
		t.Errorf("打ち切る前に取得を試みています: %v", err)
	}
}

// 版が変われば数え直す。別の更新は別の試行。
func TestAttemptsResetOnANewVersion(t *testing.T) {
	dataDir := t.TempDir()
	u := New("http://127.0.0.1:1", "agent-1", "1.4.10", dataDir)
	writeAttempts(t, dataDir, "1.4.11", maxApplyAttempts)

	if u.attemptsExhausted("1.4.12") {
		t.Error("別の版まで巻き添えで止めています")
	}
}

// 上限に達していなければ止めない。1 回目の失敗が一時的なこともある。
func TestBelowTheLimitStillApplies(t *testing.T) {
	dataDir := t.TempDir()
	u := New("http://127.0.0.1:1", "agent-1", "1.4.10", dataDir)
	writeAttempts(t, dataDir, "1.4.11", maxApplyAttempts-1)

	if u.attemptsExhausted("1.4.11") {
		t.Error("上限前に止めています")
	}
}

// 記録が無い／壊れているときは止めない。**数えられないことを理由に更新を
// 諦めるのは、この歯止めが防ごうとしている障害より重い。**
func TestUnreadableAttemptsDoNotBlockUpdates(t *testing.T) {
	dataDir := t.TempDir()
	u := New("http://127.0.0.1:1", "agent-1", "1.4.10", dataDir)

	if u.attemptsExhausted("1.4.11") {
		t.Error("記録が無いだけで止めています")
	}
	if err := os.WriteFile(filepath.Join(dataDir, ".update-attempts"), []byte("{壊れた"), 0o644); err != nil {
		t.Fatal(err)
	}
	if u.attemptsExhausted("1.4.11") {
		t.Error("壊れた記録で止めています")
	}
}

// 数え上げが積み上がること。ここが増えないと歯止めは永久に効かない。
func TestRecordAttemptCounts(t *testing.T) {
	dataDir := t.TempDir()
	u := New("http://127.0.0.1:1", "agent-1", "1.4.10", dataDir)

	for i := 1; i <= 3; i++ {
		u.recordAttempt("1.4.11")
		if got := readAttempts(t, dataDir).Attempts; got != i {
			t.Fatalf("%d 回目の記録が %d 件になっています", i, got)
		}
	}
	// 版が変われば 1 に戻る。
	u.recordAttempt("1.4.12")
	a := readAttempts(t, dataDir)
	if a.Version != "1.4.12" || a.Attempts != 1 {
		t.Errorf("版が変わったのに数え直していません: %+v", a)
	}
}

func writeAttempts(t *testing.T, dataDir, version string, n int) {
	t.Helper()
	b, err := json.Marshal(applyAttempts{Version: version, Attempts: n})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, ".update-attempts"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func readAttempts(t *testing.T, dataDir string) applyAttempts {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dataDir, ".update-attempts"))
	if err != nil {
		t.Fatal(err)
	}
	var a applyAttempts
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

// **版を据え置いたまま中身だけ入れ替える更新が、成功の積み上げで止まらないこと。**
//
// 数える単位が版だったとき、この形の更新は 3 回目で永久に止まった。入れ替えが
// 毎回成功していても、成功の合図が「版が変わること」なので数えが戻らず、
// 同じ版の山が積み上がり続けるためである。歯止めは壊れた環境を打ち切るための
// もので、直った更新を打ち切るためのものではない。
func TestSameVersionDifferentContentIsCountedSeparately(t *testing.T) {
	dataDir := t.TempDir()
	u := New("http://127.0.0.1:1", "agent-1", "1.4.14", dataDir)

	oldDigest := strings.Repeat("a", 64)
	newDigest := strings.Repeat("b", 64)
	first := &UpdateInfo{Version: "1.4.14", Checksum: "sha256:" + oldDigest}
	second := &UpdateInfo{Version: "1.4.14", Checksum: "sha256:" + newDigest}

	writeAttempts(t, dataDir, oldDigest, maxApplyAttempts)

	if !u.attemptsExhausted(applyAttemptKey(first)) {
		t.Error("同じ実体を上限まで試した記録が効いていません")
	}
	if u.attemptsExhausted(applyAttemptKey(second)) {
		t.Error("版が同じというだけで、別の実体の更新まで止めています")
	}

}

// **Apply の門が版ではなく実体で開くこと。**
//
// 既存の端末には版で書かれた記録が残っている（この変更より前の形）。上限まで
// 積まれた 1.4.14 の記録があっても、中身の違う 1.4.14 は別の試行として通らねば
// ならない。ここが版のままだと、9/16 のビルドで止まっていた端末——記録が
// 上限に達していた端末——には、直した 1.4.14 が永久に入らない。
func TestApplyOpensTheGateOnContentNotVersion(t *testing.T) {
	dataDir := t.TempDir()
	u := New("http://127.0.0.1:1", "agent-1", "1.4.14", dataDir)

	// 版で上限まで積まれた、古い形の記録。
	writeAttempts(t, dataDir, "1.4.14", maxApplyAttempts)

	info := &UpdateInfo{Version: "1.4.14", Checksum: "sha256:" + strings.Repeat("b", 64)}
	err := u.Apply(context.Background(), info)
	if err == nil {
		t.Fatal("到達できないサーバ相手に成功しています")
	}
	// ここを通れば次はネットワークに出るので、失敗はマニフェスト取得側になる。
	if strings.Contains(err.Error(), "入れ替えが失敗") {
		t.Errorf("中身の違う更新を、版の記録で打ち切っています: %v", err)
	}
	if !strings.Contains(err.Error(), "真正性") {
		t.Errorf("門の先（署名済み一覧の取得）まで進んでいません: %v", err)
	}
}

// ダイジェストを名乗らないサーバ相手では、これまでどおり版で数える。
func TestWithoutAChecksumTheVersionStillCounts(t *testing.T) {
	dataDir := t.TempDir()
	u := New("http://127.0.0.1:1", "agent-1", "1.4.10", dataDir)
	writeAttempts(t, dataDir, "1.4.11", maxApplyAttempts)

	err := u.Apply(context.Background(), &UpdateInfo{Version: "1.4.11"})
	if err == nil || !strings.Contains(err.Error(), "入れ替えが失敗") {
		t.Fatalf("版だけの記録で打ち切れていません: %v", err)
	}
}

// 打ち切りの文言に、版と実体の頭が両方出ること。**どちらか片方では現物を
// 特定できない**（版が同じ実体が複数あるのが、そもそもの発端である）。
func TestTheRefusalNamesBothTheVersionAndTheContent(t *testing.T) {
	dataDir := t.TempDir()
	u := New("http://127.0.0.1:1", "agent-1", "1.4.14", dataDir)
	digest := strings.Repeat("c", 64)
	writeAttempts(t, dataDir, digest, maxApplyAttempts)

	err := u.Apply(context.Background(), &UpdateInfo{Version: "1.4.14", Checksum: "sha256:" + digest})
	if err == nil {
		t.Fatal("上限を超えても適用しようとしています")
	}
	if !strings.Contains(err.Error(), "1.4.14") || !strings.Contains(err.Error(), digest[:8]) {
		t.Errorf("版と実体のどちらかが出ていません: %v", err)
	}
}
