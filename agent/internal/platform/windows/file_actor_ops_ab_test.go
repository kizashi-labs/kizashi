//go:build windows

package windows

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A と B を分ける計器の検査（25-9-3）と、残差の鍵別内訳（25-9-2）。
//
// ★★**守るべき性質は「来なかった」と「来たが消えた」を別の値で見せること。**
// 遠い照会（順 24）までの計器では、どちらも `recorded_later_far=false` という
// **同じ 1 つの姿**になっていた。25-8 はそれを「来ない」寄りに読みかけ、
// #1888 のレビューで撤回した。`puts_since_miss` はその区別そのものなので、
// 検査するのは次の 4 つ:
//
//   - 何も入らなければ `puts_watched=true` かつ `puts_since_miss=0`（A）
//   - **入ってから引かれたら** far=false のまま `puts_since_miss>0`（B）
//   - 見張れなかった標本は **0 ではなく `puts_watched=false`**
//   - 近い照会で見えた標本は見張りを**返す**（返さないと以後が判定不能になる）
//
// 鍵別の内訳は 1 つ: **間引く前に数えていること**（標本の件数ではない）。

// fieldOf は JSON 1 行から `"name":<値>` の値を取り出す（文字列化したまま）。
func fieldOf(t *testing.T, line, name string) string {
	t.Helper()
	needle := `"` + name + `":`
	i := strings.Index(line, needle)
	if i < 0 {
		t.Fatalf("行に %s がありません。\n行: %s", name, line)
	}
	rest := line[i+len(needle):]
	end := strings.IndexAny(rest, ",}")
	if end < 0 {
		end = len(rest)
	}
	return strings.TrimSpace(rest[:end])
}

// ★★**何も入らなかった外れは、0 件と名乗れること（仮説 A）。**
//
// これが `puts_watched=false` で出ると、A を主張する根拠が無くなる ——
// 「見ていない」を「入らなかった」と読む経路そのものである。
func TestANeverArrivingRecordReportsZeroPutsAndSaysItWasWatched(t *testing.T) {
	buf := setupFarCheck(t)
	const key = `\device\harddiskvolume1\never-arrives.txt`

	noteFileOpMiss(fileOpDelete, key, `C:\never-arrives.txt`)
	waitForNearLine(t, buf, key)
	far := waitForFarLine(t, buf, key)

	if got := fieldOf(t, far, "recorded_later_far"); got != "false" {
		t.Fatalf("遠い照会が true になっています（何も入れていません）: %s", got)
	}
	if got := fieldOf(t, far, "puts_watched"); got != "true" {
		t.Fatalf("**見張れたと名乗っていません**（puts_watched=%s）。"+
			"これだと 0 件を「入らなかった」と読めません。\n行: %s", got, far)
	}
	if got := fieldOf(t, far, "puts_since_miss"); got != "0" {
		t.Fatalf("控えを 1 つも入れていないのに puts_since_miss=%s です。\n行: %s", got, far)
	}
}

// ★★**この検査が本体である（仮説 B）。**
//
// 外れたあとに控えが**入り**、遠い照会の前に**引かれる**。棚は空なので
// `recorded_later_far=false` になるが、**`puts_since_miss` は 1 を指す**。
// 計器が無かったときは、この状況が「来なかった」と区別できなかった。
func TestARecordThatArrivedAndWasTakenIsNotReportedAsNeverArriving(t *testing.T) {
	buf := setupFarCheck(t)
	const key = `\device\harddiskvolume1\taken-by-the-next-op.txt`

	noteFileOpMiss(fileOpRename, key, `C:\taken-by-the-next-op.txt`)
	// 近い照会が外すのを待ってから動かす。**順序を時間に委ねない。**
	near := waitForNearLine(t, buf, key)
	if got := fieldOf(t, near, "recorded_later"); got != "false" {
		t.Fatalf("近い照会が見えてしまいました（この検査は外れから始めます）: %s", got)
	}

	// 控えが入る（ここで見張りが 1 つ数える）…
	recordFileOp(fileOpRename, key, 4242, false)
	// …そして同じパスへの次の操作が引いていく。
	if _, pid, ok := takeFileOpNow(fileOpRename, key); !ok || pid != 4242 {
		t.Fatalf("控えを引けませんでした（ok=%v pid=%d）。検査の前提が崩れています", ok, pid)
	}

	far := waitForFarLine(t, buf, key)
	if got := fieldOf(t, far, "recorded_later_far"); got != "false" {
		t.Fatalf("棚は空にしたのに far=%s です。検査の前提が崩れています。\n行: %s", got, far)
	}
	if got := fieldOf(t, far, "puts_watched"); got != "true" {
		t.Fatalf("見張れたと名乗っていません（puts_watched=%s）。\n行: %s", got, far)
	}
	if got := fieldOf(t, far, "puts_since_miss"); got != "1" {
		t.Fatalf("★**来たのに「来ていない」と読める行になっています。** "+
			"控えは入って引かれたので puts_since_miss は 1 のはずですが %s です。"+
			"これが 0 だと、仮説 B（次の操作が先に引いた）を A（書き手が居ない）と"+
			"区別できません。\n行: %s", got, far)
	}
}

// ★★**見張れなかった標本は 0 と名乗らないこと。**
//
// 同じ鍵の外れが重なると、先の見張りの数字が後の外れの答えに見える。
// そこで 2 本目は `puts_watched=false` になり、読み取りは分母から外す。
func TestASecondMissOnTheSameKeyIsReportedAsNotWatched(t *testing.T) {
	buf := setupFarCheck(t)
	const key = `\device\harddiskvolume1\missed-twice.txt`

	// 1 本目が見張りを取る。
	if _, ok := watchOpKeyPuts(fileOpKey{kind: fileOpDelete, path: key}); !ok {
		t.Fatal("1 本目が見張りを取れませんでした")
	}
	// 2 本目（これが計器を通る側）。
	noteFileOpMiss(fileOpDelete, key, `C:\missed-twice.txt`)
	waitForNearLine(t, buf, key)
	far := waitForFarLine(t, buf, key)

	if got := fieldOf(t, far, "puts_watched"); got != "false" {
		t.Fatalf("**重なった標本が「見張れた」と名乗っています**（%s）。"+
			"先の見張りの数字を後の外れの答えとして読ませる経路です。\n行: %s", got, far)
	}
}

// ★★**見張りは、上限に達したときも 0 と名乗らないこと。**
func TestAMissBeyondTheWatchCapIsReportedAsNotWatched(t *testing.T) {
	buf := setupFarCheck(t)

	fileOpMu.Lock()
	for i := 0; i < fileOpWatchMax; i++ {
		fileOpWatch[fileOpKey{kind: fileOpDelete, path: fmt.Sprintf(`\device\filler\%d`, i)}] = opWatch{id: fileOpWatchSeq.Add(1)}
	}
	fileOpMu.Unlock()

	const key = `\device\harddiskvolume1\past-the-cap.txt`
	noteFileOpMiss(fileOpDelete, key, `C:\past-the-cap.txt`)
	waitForNearLine(t, buf, key)
	far := waitForFarLine(t, buf, key)

	if got := fieldOf(t, far, "puts_watched"); got != "false" {
		t.Fatalf("上限に達しているのに「見張れた」と名乗っています（%s）。\n行: %s", got, far)
	}
}

// ★★**近い照会で見えた標本は、見張りを返すこと。**
//
// 返さないと上限 256 まで溜まり、**以後の標本が全部「判定不能」になる**。
// 計器が静かに死ぬ型なので、値で止める。
func TestTheWatchIsReleasedWhenTheNearCheckSawTheRecord(t *testing.T) {
	buf := setupFarCheck(t)
	const key = `\device\harddiskvolume1\near-hit-releases.txt`

	// 近い照会から見える控えを、競争なしに作る（`putOpShelfAt` の注記）。
	putOpShelfAt(fileOpDelete, key, 777, time.Now().Add(50*time.Millisecond))
	noteFileOpMiss(fileOpDelete, key, `C:\near-hit-releases.txt`)
	near := waitForNearLine(t, buf, key)
	if got := fieldOf(t, near, "recorded_later"); got != "true" {
		t.Fatalf("近い照会が見えていません（この検査は近い当たりから始めます）: %s\n行: %s", got, near)
	}

	deadline := time.Now().Add(fileActorLateCheck + waitSlack)
	for time.Now().Before(deadline) {
		fileOpMu.Lock()
		n := len(fileOpWatch)
		fileOpMu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	fileOpMu.Lock()
	n := len(fileOpWatch)
	fileOpMu.Unlock()
	t.Fatalf("★**近い照会で見えた標本が見張りを返していません**（残り %d 件）。"+
		"溜まると以後の標本が全部 puts_watched=false になり、計器が静かに死にます。", n)
}

// ★★**取れなかった標本は、他人の見張りを外せないこと（#1990 のレビュー）。**
//
// 持ち主の検査が無いと、この順序で計器が嘘をつく:
//
//	A が鍵 K の見張りを取り、控えが 1 件入る（puts=1）
//	B は同じ K で取れないのに、近い当たりで見張りを外し、A の数字を消す
//	C が空いた K を取り直す（puts=0）
//	A の遠い照会が **C の数字**を読み、puts_watched=true / puts=0 と報告する
//
// つまり**入ったのに「入らなかった（A）」と出る** —— 分けようとしている当の
// 2 つを取り違える。番号で持ち主を見分けるので、A の見張りは A しか外せない。
func TestAFailedWatchCannotReleaseAnotherSamplesWatch(t *testing.T) {
	setupFileOps(t)
	const key = `\device\harddiskvolume1\owned-watch.txt`
	k := fileOpKey{kind: fileOpDelete, path: key}

	idA, ok := watchOpKeyPuts(k)
	if !ok || idA == 0 {
		t.Fatalf("A が見張りを取れませんでした（id=%d ok=%v）", idA, ok)
	}
	// 控えが 1 件入る（A が数えるはずの put）。
	recordFileOp(fileOpDelete, key, 1234, false)

	// B は取れない。
	if idB, ok := watchOpKeyPuts(k); ok || idB != 0 {
		t.Fatalf("B が同じ鍵の見張りを取れてしまいました（id=%d）", idB)
	}
	// その B が外そうとしても、**消えないこと**。
	if n, ok := takeOpKeyPuts(k, 0); ok || n != 0 {
		t.Fatalf("持ち主でない標本が見張りを外せました（n=%d ok=%v）", n, ok)
	}
	if n, ok := takeOpKeyPuts(k, idA+9999); ok || n != 0 {
		t.Fatalf("違う番号で見張りを外せました（n=%d ok=%v）", n, ok)
	}

	// A の数字が残っていること。**ここが本番** ——
	// 消えていたら、A は 0 件を「入らなかった」として報告する。
	n, ok := takeOpKeyPuts(k, idA)
	if !ok {
		t.Fatal("★**A の見張りが消えています。** " +
			"取れなかった標本に外されると、A は入った控えを「入らなかった」と報告します。")
	}
	if n != 1 {
		t.Fatalf("A が数えた件数が 1 ではありません（%d）。控えは 1 件入れました", n)
	}
}

// 近い当たりの経路でも、取れなかった標本が他人の見張りを外さないこと。
//
// ★**上の検査は道具を直接呼ぶ。こちらは `noteFileOpMiss` を通す** ——
// 守りを片方の経路にだけ入れて、もう片方から漏らすのが実際に起きた形である。
func TestANearHitFromAnUnwatchedSampleLeavesTheOwnersWatch(t *testing.T) {
	buf := setupFarCheck(t)
	const key = `\device\harddiskvolume1\near-hit-of-a-borrowed-key.txt`
	k := fileOpKey{kind: fileOpDelete, path: key}

	// A（持ち主）。この検査では遠い照会まで走らせない。
	idA, ok := watchOpKeyPuts(k)
	if !ok {
		t.Fatal("A が見張りを取れませんでした")
	}
	// ★**`recordFileOp` では近い照会が当たらない。** 控えの時刻が `now` に
	// なるので、外れより前に入れると `at.After(missAt)` が偽になる（最初は
	// これで書いて落ちた）。時刻を少し未来にして差し込めば、順序が
	// スケジューラに依らず決まる（`putOpShelfAt` の注記）。
	// この検査が見るのは**見張りが生き残るか**だけなので、`puts` は 0 でよい。
	putOpShelfAt(fileOpDelete, key, 4321, time.Now().Add(50*time.Millisecond))

	// B は同じ鍵で外れ、**近い照会で当たる**（棚に A の控えがある）。
	noteFileOpMiss(fileOpDelete, key, `C:\near-hit-of-a-borrowed-key.txt`)
	near := waitForNearLine(t, buf, key)
	if got := fieldOf(t, near, "recorded_later"); got != "true" {
		t.Fatalf("近い照会が当たっていません（この検査は近い当たりから始めます）: %s", got)
	}

	// B の近い当たりの処理が走ったあとも、A の見張りが生きていること。
	deadline := time.Now().Add(fileActorLateCheck + waitSlack)
	for {
		fileOpMu.Lock()
		w, exists := fileOpWatch[k]
		fileOpMu.Unlock()
		if !exists || w.id != idA {
			t.Fatalf("★**取れなかった標本が、近い当たりの経路で A の見張りを外しました**"+
				"（exists=%v）。A はこのあと他人の数字を読みます。", exists)
		}
		if time.Now().After(deadline) {
			return // 期限まで生きていた
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ─── 残差の鍵別内訳（25-9-2） ─────────────────────────────────────────────

// ★★**間引く前に数えていること。**
//
// 標本は 2 つの門（時間 1 分・累計 50 件）で間引かれている（25-7-a）。
// 標本の鍵を数えても母集団の分布にはならないので、**残差の内訳は
// `noteFileOpMiss` の入口で数えなければならない**。
//
// だから「標本が 1 件しか出ない窓で、外れを 30 件起こす」。鍵別の表が
// **30 件**を指していれば入口で数えており、**1 件**なら標本を数えている。
func TestMissesAreCountedPerKeyBeforeTheSamplingGates(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)

	const key = `\device\harddiskvolume1\windows\system32\sru\sru.log`
	const n = 30
	for i := 0; i < n; i++ {
		noteFileOpMiss(fileOpRename, key, `C:\Windows\System32\sru\sru.log`)
	}

	top, other, distinct := topOpMissKeys(8)
	if other != 0 || distinct != 1 {
		t.Fatalf("鍵 1 本しか使っていないのに other=%d distinct=%d です", other, distinct)
	}
	want := fmt.Sprintf("%d %s", n, key)
	if len(top) != 1 || top[0] != want {
		t.Fatalf("★**外れの件数が標本の件数になっています。** "+
			"入口で数えていれば %q ですが %q でした。標本は門で間引かれるので、"+
			"これを率の分母にすると 25-7-a と同じ誤りになります。", want, top)
	}
}

// 上限に達したあとの新しい鍵は `other` に入り、表の件数は上限で止まること。
//
// ★**これは表が「上位 N 件」ではなく「最初に現れた N 件」である証拠**でもある。
// 読む側がそれを知らないと、「表に無い＝少ない」と読んでしまう。
func TestTheKeyTableCapsAndCountsTheRestAsOther(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)

	for i := 0; i < fileOpMissKeysMaxLen; i++ {
		noteFileOpMiss(fileOpDelete, fmt.Sprintf(`\device\harddiskvolume1\k%d`, i), "")
	}
	// 表は満杯。ここから先は other へ。
	for i := 0; i < 5; i++ {
		noteFileOpMiss(fileOpDelete, fmt.Sprintf(`\device\harddiskvolume1\late%d`, i), "")
	}

	_, other, distinct := topOpMissKeys(8)
	if distinct != fileOpMissKeysMaxLen {
		t.Fatalf("表の鍵数が上限で止まっていません（distinct=%d, 上限 %d）", distinct, fileOpMissKeysMaxLen)
	}
	if other != 5 {
		t.Fatalf("上限後の 5 件が other に入っていません（other=%d）。"+
			"黙って捨てると、表の網羅性を読む側が測れません。", other)
	}
}

// 並びが件数→鍵で決まること。**走行ごとに変わると差分が読めない。**
func TestTopKeysAreOrderedByCountThenKey(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)

	for i := 0; i < 3; i++ {
		noteFileOpMiss(fileOpDelete, `\device\b-three`, "")
	}
	for i := 0; i < 3; i++ {
		noteFileOpMiss(fileOpDelete, `\device\a-three`, "")
	}
	noteFileOpMiss(fileOpDelete, `\device\z-one`, "")

	top, _, _ := topOpMissKeys(8)
	want := []string{`3 \device\a-three`, `3 \device\b-three`, `1 \device\z-one`}
	if len(top) != len(want) {
		t.Fatalf("上位の件数が合いません: %q", top)
	}
	for i := range want {
		if top[i] != want[i] {
			t.Fatalf("並びが件数→鍵になっていません。\n得: %q\n期: %q", top, want)
		}
	}
}

// ─── 期限切れ側の内訳（25-11） ─────────────────────────────────────────────

// ★★**残差は 2 つの経路から来る。片方だけ数えて「残差の内訳」と呼ばないこと。**
//
// `noteFileOpMiss` を通るのは「待ち切って見つからなかった」分（`op_missed`）で、
// **控えはあったが期限切れだった分（`op_expired`）は `takeFileOpNow` の別経路**
// にある。実測 (2026-11-19、ENDPOINT-01) では**期限切れが残差の 64%** で、
// 最初の実装は**大きい側を数えていなかった**。
func TestExpiredTakesAreCountedPerKey(t *testing.T) {
	setupFileOps(t)
	const key = `\device\harddiskvolume1\expired-entry.txt`

	// 期限より古い控えを置く（`fileActorTTL` を跨がせる）。
	putOpShelfAt(fileOpDelete, key, 4242, time.Now().Add(-fileActorTTL-time.Second))

	before := fileOpExpired.Load()
	if _, _, ok := takeFileOpNow(fileOpDelete, key); !ok {
		t.Fatal("期限切れの控えは ok=true で返る約束です（検査の前提が崩れています）")
	}
	if got := fileOpExpired.Load() - before; got != 1 {
		t.Fatalf("op_expired が 1 増えていません（%d）", got)
	}

	top, other, distinct := topOpExpiredKeys(8)
	want := "1 " + key
	if distinct != 1 || other != 0 || len(top) != 1 || top[0] != want {
		t.Fatalf("★**期限切れの鍵が数えられていません。** "+
			"これが無いと、残差の大きい側（実測 64%%）の内訳が出ず、"+
			"25-9-2 の問い（sru.log を除いた残差）に答えられません。\n"+
			"得: top=%q other=%d distinct=%d\n期: top=[%q] other=0 distinct=1",
			top, other, distinct, want)
	}
}

// ★**2 つの表が混ざらないこと。** 足して残差になる関係なので、
// 片方にもう片方が入ると二重に数える。
func TestTheTwoResidualTablesDoNotMix(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)

	const missKey = `\device\harddiskvolume1\only-missed.txt`
	const expKey = `\device\harddiskvolume1\only-expired.txt`

	noteFileOpMiss(fileOpDelete, missKey, "")
	putOpShelfAt(fileOpDelete, expKey, 7, time.Now().Add(-fileActorTTL-time.Second))
	if _, _, ok := takeFileOpNow(fileOpDelete, expKey); !ok {
		t.Fatal("期限切れの控えを引けませんでした")
	}

	mTop, _, mDistinct := topOpMissKeys(8)
	eTop, _, eDistinct := topOpExpiredKeys(8)
	if mDistinct != 1 || len(mTop) != 1 || mTop[0] != "1 "+missKey {
		t.Fatalf("外れの表に期限切れが混ざっています: %q", mTop)
	}
	if eDistinct != 1 || len(eTop) != 1 || eTop[0] != "1 "+expKey {
		t.Fatalf("期限切れの表に外れが混ざっています: %q", eTop)
	}
}

// --- 25-13-5 で足した 2 つ -------------------------------------------------
//
// どちらも「読み違えを起こさないこと」を測る検査で、振る舞いの検査ではない。

// ★**`other=0` は「全件表示」を意味しない。** これが 25-13 で踏んだ誤りで、
// 当時の検査は 2 つの上限（表の 64・出力の n）を**別々にしか測っていなかった**。
// この検査は**両方を同時に**置いて、`other=0` のまま行が欠けうることを示す。
func TestOtherZeroDoesNotMeanEveryKeyIsPrinted(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)

	// 表の上限（64）より少ないので other は 0 のままになる。
	const keys = 12
	for i := 0; i < keys; i++ {
		noteFileOpMiss(fileOpDelete, fmt.Sprintf(`\device\harddiskvolume1\k%02d.txt`, i), "")
	}

	top, other, distinct := topOpMissKeys(8)
	if other != 0 {
		t.Fatalf("表から溢れていないはずです: other=%d", other)
	}
	if distinct != keys {
		t.Fatalf("鍵の数が合いません: distinct=%d want=%d", distinct, keys)
	}
	// ★ここが要点: other=0・distinct=12 なのに、並ぶのは 8 行だけ。
	if len(top) != 8 {
		t.Fatalf("出力は n で切られるはずです: %d 行", len(top))
	}

	// 実装が出す数（= 表の上限）で呼べば、全件が並ぶ。これが 25-13-5 の直し。
	top, other, distinct = topOpMissKeys(fileOpMissKeysMaxLen)
	if other != 0 || distinct != keys || len(top) != keys {
		t.Fatalf("上限と同じ数で呼べば全件並ぶはずです: 行=%d distinct=%d other=%d",
			len(top), distinct, other)
	}
}

// ★**内訳の行が実際に全件を運ぶこと。** 上の検査は `topOpMissKeys` の振る舞いを
// 測るだけなので、**発する側が 8 を渡したままでも通る**（25-13 の誤りがそのまま
// 残る）。守りたいのは呼び出し側の選択なので、そこに当てる。
func TestTheResidualLineCarriesEveryKeyNotJustTheTopFew(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)

	const keys = 20 // 8 より多く、表の上限（64）より少ない
	for i := 0; i < keys; i++ {
		noteFileOpMiss(fileOpDelete, fmt.Sprintf(`\device\harddiskvolume1\m%02d.txt`, i), "")
		key := fmt.Sprintf(`\device\harddiskvolume1\e%02d.txt`, i)
		putOpShelfAt(fileOpDelete, key, uint32(200+i), time.Now().Add(-fileActorTTL-time.Second))
		if _, _, ok := takeFileOpNow(fileOpDelete, key); !ok {
			t.Fatalf("期限切れの控えを引けませんでした: %s", key)
		}
	}

	mTop, mOther, mDistinct, eTop, eOther, eDistinct := residualKeyLines()
	if mDistinct != keys || len(mTop) != keys || mOther != 0 {
		t.Fatalf("外れ側が全件ではありません: 行=%d distinct=%d other=%d", len(mTop), mDistinct, mOther)
	}
	if eDistinct != keys || len(eTop) != keys || eOther != 0 {
		t.Fatalf("期限切れ側が全件ではありません: 行=%d distinct=%d other=%d", len(eTop), eDistinct, eOther)
	}
}

func TestExpiredLagGoesIntoBucketsAndTracksTheMax(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)

	// TTL（5 秒）より後だけがここに来る。刻みの境い目をまたいで置く。
	for i, age := range []time.Duration{
		6 * time.Second,  // 5〜10
		9 * time.Second,  // 5〜10
		20 * time.Second, // 10〜30
		90 * time.Second, // 30 超。最大になる
	} {
		key := fmt.Sprintf(`\device\harddiskvolume1\lag%d.txt`, i)
		putOpShelfAt(fileOpDelete, key, uint32(100+i), time.Now().Add(-age))
		if _, _, ok := takeFileOpNow(fileOpDelete, key); !ok {
			t.Fatalf("期限切れの控えを引けませんでした: %s", key)
		}
	}

	if got := fileOpExpiredLag5to10.Load(); got != 2 {
		t.Fatalf("5〜10 秒の刻み: %d want 2", got)
	}
	if got := fileOpExpiredLag10to30.Load(); got != 1 {
		t.Fatalf("10〜30 秒の刻み: %d want 1", got)
	}
	if got := fileOpExpiredLag30plus.Load(); got != 1 {
		t.Fatalf("30 秒超の刻み: %d want 1", got)
	}
	// 最大は 90 秒ぶん。putOpShelfAt からの経過で数 ms 増えるので下限で見る。
	if got := fileOpExpiredLagMaxMs.Load(); got < 90_000 || got > 95_000 {
		t.Fatalf("最大が 90 秒付近ではありません: %d ms", got)
	}
	// 刻みの合計は op_expired と一致する（残差の会計が閉じる条件）。
	sum := fileOpExpiredLag5to10.Load() + fileOpExpiredLag10to30.Load() + fileOpExpiredLag30plus.Load()
	if sum != 4 {
		t.Fatalf("刻みの合計が期限切れの件数と違います: %d want 4", sum)
	}
}

// ★**TTL 内で引けた控えは刻みに入らない。** 入れてしまうと「遅れの分布」が
// 「引き当て全体の分布」になり、95.9% の正常な引き当てで薄まって読めなくなる。
func TestAnOnTimeTakeIsNotCountedAsLag(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)

	const key = `\device\harddiskvolume1\on-time.txt`
	putOpShelfAt(fileOpDelete, key, 7, time.Now())
	if _, _, ok := takeFileOpNow(fileOpDelete, key); !ok {
		t.Fatal("控えを引けませんでした")
	}
	if n := fileOpExpiredLag5to10.Load() + fileOpExpiredLag10to30.Load() +
		fileOpExpiredLag30plus.Load(); n != 0 {
		t.Fatalf("期限内の引き当てが刻みに入りました: %d 件", n)
	}
	if ms := fileOpExpiredLagMaxMs.Load(); ms != 0 {
		t.Fatalf("期限内の引き当てが最大を動かしました: %d ms", ms)
	}
}
