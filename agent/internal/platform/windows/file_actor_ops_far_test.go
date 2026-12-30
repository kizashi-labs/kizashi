//go:build windows

package windows

import (
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 2 度目の照会（順 24）の検査。
//
// ★★**この計器が守るべき性質は「打ち切りを打ち切りと分けて見せる」こと。**
// 近い照会（`fileActorLateCheck` = 3 秒）だけでは、3.1 秒で来たものと永久に
// 来ないものが同じ `recorded_later=false` になる。23-4 でそれを「来ない分」と
// 断定して間違えた。遠い照会が足す情報はただ 1 つ —— **「近い照会では
// 見えなかったが、来ていた」という箱**である。
//
// だから検査するのは 4 つ:
//
//   - 遠い期限が近い期限より**後**にあること（逆なら遠い行が近い時刻で出る）
//   - 近い照会と遠い照会の**あいだ**に来たものが遠い行で true になること
//   - 来なければ遠い行で false になること
//   - **近い照会で見えたものに遠い行を出さないこと**（二重に数える）

// 近い照会・遠い照会を短くして、ログを受ける。
func setupFarCheck(t *testing.T) *syncBuffer {
	t.Helper()
	setupFileOps(t)
	resetOpMissSampler(t)

	buf := &syncBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	savedNear, savedFar := fileActorLateCheck, fileOpLateCheckFar
	// ★★**余裕を広く取る。** 最初は 40ms / 200ms にしていて、**実際に落ちた**
	// —— `waited_ms=40` の照会が miss から 138ms 後に発火した（この機は
	// セッションが複数動いている）。時間で区切る検査の余裕は、機械が止まる
	// 長さより広く取る。
	fileActorLateCheck, fileOpLateCheckFar = 120*time.Millisecond, 1200*time.Millisecond
	t.Cleanup(func() { fileActorLateCheck, fileOpLateCheckFar = savedNear, savedFar })
	return buf
}

// waitSlack は「期限そのもの」に足す待ちの余裕。
//
// ★★**待ち上限は、待っている期限から導くこと。固定値にしない。**
// 遠い行を待つ上限を**固定の 5 秒**にしていたら、近い照会 4 秒・遠い照会 5 秒に
// 設定した検査（`TestALossBeforeTheNearCheckStillShowsInTheFarLine`）で
// **上限と出る時刻が同時**になり、CI の Windows ランナーで落ちた（所要
// ちょうど 5.00 秒）。手元では 5 回とも間に合っていたので**気づけなかった**。
//
// 窓を広げた検査を足した瞬間に固定値は小さすぎになる。`fileActorLateCheck` /
// `fileOpLateCheckFar` から導けば、設定を変えても上限が付いてくる。
const waitSlack = 5 * time.Second

// ★★**行は鍵で絞る。** 前の検査が仕掛けた遠いタイマーは、こちらの検査が
// 走っているあいだに発火して**この受け皿に書く**（`slog.SetDefault` は
// グローバルなので、`t.Cleanup` で戻すより前に発火した行はここへ来る）。
// 実際に `swept-away.txt` の遠い行が `near-hit.txt` の検査の出力に現れた。
// 「遠い行があるか」を鍵なしで見ると、**他の検査の行で判定が裏返る。**
// ★★**鍵は JSON でエスケープされて出る。** 控えの鍵は `\device\harddisk…` だが、
// `slog` の JSON では `\\device\\harddisk…` になる。**生のパスで
// `strings.Contains` しても当たらない** —— 実測でこれを踏み、「近い照会の行が
// 出ていません」と出続けた（行は出ていた）。
func lineFor(buf *syncBuffer, field, key string) (string, bool) {
	jsonKey := strings.ReplaceAll(key, `\`, `\\`)
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.Contains(l, field) && strings.Contains(l, jsonKey) {
			return l, true
		}
	}
	return "", false
}

// 控えを棚に**直接**差し込む。時刻と可視性を同じ錠の中で与える。
//
// ★★**`recordFileOp` を使うと競争になる。** あれは `now := time.Now()` を
// 取ってから錠を取るので、そのあいだに止まると「控えの時刻は早いのに、棚に
// 見えるのは遅い」という状態ができる。実際にそれで落ちた —— 時刻 92ms の控えが
// 138ms に発火した近い照会から見えず、遠い照会で `lag_ms=92` として出た。
// **検査が測りたいのは順序であって、スケジューラの気分ではない。**
func putOpShelf(kind fileOpKind, key string, pid uint32) {
	putOpShelfAt(kind, key, pid, time.Now())
}

// 同じだが、控えの時刻を指定する。
//
// ★★**「近い照会が見える控え」を競争なしに作るのに要る。** `at` を少し未来に
// して**外れを記録する前**に差し込めば、(1) 棚には最初から見えていて、
// (2) `at.After(missAt)` も成り立つ。つまり「あとから来た控えが近い照会で
// 見えた」状態が、スケジューラに関係なく決まる。これをやらずに差し込む
// 順序で作ると、止まったときに前後が入れ替わって落ちる（実測）。
func putOpShelfAt(kind fileOpKind, key string, pid uint32, at time.Time) {
	fileOpMu.Lock()
	fileOps[fileOpKey{kind: kind, path: key}] = fileActorEntry{pid: pid, at: at}
	fileOpMu.Unlock()
}

// その鍵についての近い照会の行が出るまで待つ。**これを待ってから次を起こせば、
// 順序は時間に依らず決まる。**
func waitForNearLine(t *testing.T, buf *syncBuffer, key string) string {
	t.Helper()
	deadline := time.Now().Add(fileActorLateCheck + waitSlack)
	for time.Now().Before(deadline) {
		if l, ok := lineFor(buf, `"recorded_later":`, key); ok {
			return l
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("近い照会の行が出ていません（鍵 %s）。\n出力: %q", key, buf.String())
	return ""
}

// 遠い行が出るまで待つ。出なければ失敗。
func waitForFarLine(t *testing.T, buf *syncBuffer, key string) string {
	t.Helper()
	deadline := time.Now().Add(fileOpLateCheckFar + waitSlack)
	for time.Now().Before(deadline) {
		if l, ok := lineFor(buf, `"recorded_later_far":`, key); ok {
			return l
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("**2 度目の照会が出ていません（鍵 %s）。** これが無いと、"+
		"`recorded_later=false` が「来ない」なのか「まだ来ていない」なのかを"+
		"区別できないままになります。\n出力: %q", key, buf.String())
	return ""
}

// ★★**遠い期限は近い期限より後にあること。**
//
// `noteFileOpMiss` は 2 度目を `fileOpLateCheckFar - fileActorLateCheck` 後に
// 仕掛ける。差が 0 以下なら `time.AfterFunc` は**すぐに**発火するので、遠い行は
// 近い照会とほぼ同じ時刻のことを報告しながら `waited_ms` には 30 秒と名乗る。
// **計器が嘘をつく**ので、値で止める。
func TestTheFarCheckDeadlineIsAfterTheNearOne(t *testing.T) {
	if fileOpLateCheckFar <= fileActorLateCheck {
		t.Errorf("**遠い照会 %v が近い照会 %v より後にありません。** "+
			"差が 0 以下だと 2 度目はすぐ発火し、近い照会と同じことを見ながら "+
			"waited_ms には %v と名乗ります（打ち切りの裾は見えないまま、"+
			"見えたつもりになる）。",
			fileOpLateCheckFar, fileActorLateCheck, fileOpLateCheckFar)
	}
	// 近いほうの既定（3 秒）は作成側と共有している。遠いほうだけを動かして
	// この検査が通らなくなる値を踏まないように、余裕も見る。
	if gap := fileOpLateCheckFar - fileActorLateCheck; gap < time.Second {
		t.Errorf("**遠い照会と近い照会の差が %v しかありません。** ETW の "+
			"realtime は FlushTimer = 1 秒なので、1 秒未満の差では「もっと"+
			"待てば来るのか」を測れません。", gap)
	}
}

// ★**近い照会と遠い照会のあいだに来たものが、遠い行で true になること。**
//
// これが順 24 の存在理由そのもの。ここが見えないと、23 節の残り 2.75% が
// 「もっと遅れて来ている分」なのか「本当に来ない分」なのかが永久に分からない。
func TestARecordArrivingBetweenTheTwoChecksShowsUpInTheFarLine(t *testing.T) {
	buf := setupFarCheck(t)
	const p = `C:\Users\test\far-arrival.txt`
	key := lookupKeyFor(p)
	ntFor(t, p) // NT パスを引けないホストではここで skip

	noteFileOpMiss(fileOpDelete, key, p)
	// ★**近い照会が済んだのを見てから**差し込む。こうすれば「近い照会の
	// あとに届いた」は時間に依らず成り立つ（時間で待つと、止まったときに
	// 前後が入れ替わる。実測で近い照会は waited_ms=120 に対し 1,066ms 後に
	// 発火した）。
	near := waitForNearLine(t, buf, key)
	if !strings.Contains(near, `"recorded_later":false`) {
		t.Fatalf("近い照会が false になっていません（この標本の前提が崩れています）。\n行: %q", near)
	}
	putOpShelf(fileOpDelete, key, 4242)

	far := waitForFarLine(t, buf, key)
	if !strings.Contains(far, `"recorded_later_far":true`) {
		t.Errorf("**近い照会のあとに来た控えが、遠い照会でも見えていません。** "+
			"打ち切りの裾を数えられないので、残りを「来ない分」と断定する"+
			"誤り（23-4）が直りません。\n行: %q", far)
	}
	// 遅れは控えの時刻から出ていること（0 なら時刻を見ていない）。
	if strings.Contains(far, `"lag_ms":0,`) {
		t.Errorf("遠い行の遅れが 0 です（控えの時刻を見ていません）。\n行: %q", far)
	}
}

// 棚から消えた件数の**累計を非ゼロにする**。両方の経路を実際に起こす。
//
// ★★**これが無いと「累計を載せる」変異が捕まらない。** 累計がまだ 0 の状態で
// 「0 であること」を検査しても、差分と累計を区別できない（実測でそうなった:
// 累計に差し替える変異が緑のまま通った）。**閾値は落としたい値で変異させ、
// 変異が捕まらなければ検査のほうを直す。**
func makeShelfHistory(t *testing.T) {
	t.Helper()
	// 経路 1: 期限切れのまとめ掃除
	if swept := triggerTTLSweep(t, fileOpMax); swept == 0 {
		t.Fatal("掃除を起こせていません")
	}
	// 経路 2: 満杯での押し出し。**新しい**控えで埋めるので掃除は何も消さず、
	// 最古の押し出しだけが起きる。
	//
	// ★**上限より多めに入れる。** 他の検査の待ち行列のワーカーが生きていると
	// `takeFileOpNow` が控えを引いて件数を減らすので、ちょうど上限ぶんだと
	// 押し出しに入らないことがある（下の注記の実測）。
	now := time.Now()
	fileOpMu.Lock()
	for i := 0; i < fileOpMax+256; i++ {
		fileOps[fileOpKey{kind: fileOpRename, path: `\device\harddiskvolume1\fresh\` + strconv.Itoa(i)}] =
			fileActorEntry{pid: uint32(2000 + i), at: now.Add(time.Duration(i) * time.Microsecond)}
	}
	fileOpMu.Unlock()
	before := fileOpEvicted.Load()
	recordFileOp(fileOpRename, `\device\harddiskvolume1\evict-trigger`, 8888, false)
	// ★★**押し出しは「起きたら儲け」にする。Fatal にしない。**
	//
	// この下ごしらえが必要なのは「**累計が非ゼロ**の状態を作る」ことだけで、
	// 掃除（上の `triggerTTLSweep`）だけでもそれは満たせる。押し出しを必須に
	// すると、**棚の件数が上限を割った瞬間に落ちる**検査になる —— パッケージ
	// 全体を走らせると他の検査の待ち行列のワーカーが生きていて、`takeFileOpNow`
	// が控えを引いて件数を減らすので、`recordFileOp` が押し出しに入らない。
	//
	// **実測 (2026-11-10)**: 手元では `-run` で絞っていたので 10 回連続緑。
	// CI の Windows ランナー（パッケージ全体）で `押し出しを起こせていません`
	// として落ちた。**絞った走行は、絞ったぶんの干渉を見ない。**
	if fileOpEvicted.Load() == before {
		t.Logf("押し出しは起きなかった（棚の件数が上限を割った）。掃除の累計 %d で"+
			"この検査の目的は満たせているので続ける", fileOpTTLSwept.Load())
	}
	// ★**要るのはこれ。** どちらか一方でも累計が非ゼロなら、「累計を載せる」
	// 変異は差分 0 の検査に捕まる。
	if fileOpTTLSwept.Load() == 0 && fileOpEvicted.Load() == 0 {
		t.Fatalf("累計が 2 つとも 0 のままです（swept=%d evicted=%d）。この状態では"+
			"「累計を載せる」変異を捕まえられません",
			fileOpTTLSwept.Load(), fileOpEvicted.Load())
	}
	// 棚を空に戻す（以降の照会が居残りを引かないように）。
	fileOpMu.Lock()
	fileOps = map[fileOpKey]fileActorEntry{}
	fileOpMu.Unlock()
}

// ★**来なければ遠い行で false になること。**
//
// true しか出ない実装なら「来ない分」が消える。あわせて、棚から消えた件数が
// **累計ではなく差分**であることも見る。
func TestANeverArrivingRecordIsFalseInTheFarLine(t *testing.T) {
	buf := setupFarCheck(t)
	const p = `C:\Users\test\never-far.txt`
	ntFor(t, p) // NT パスを引けないホストではここで skip
	// 外れる**前**に棚から消えた分があったことにする。差分なら 0、累計なら
	// 非ゼロになるので、ここで初めて 2 つが区別できる。
	makeShelfHistory(t)
	key := lookupKeyFor(p)
	noteFileOpMiss(fileOpDelete, key, p)

	out := waitForFarLine(t, buf, key)
	if !strings.Contains(out, `"recorded_later_far":false`) {
		t.Errorf("控えが来ていないのに遠い照会が false になっていません。\n出力: %q", out)
	}
	// 「来なかった」と読んでよいかの判定材料が同じ行にあること。
	// 別の行を突き合わせないと読めない計器は、突き合わせを忘れた側が勝つ。
	//
	// ★**棚から消える経路は 2 つある。** 満杯での押し出しと、満杯のときの
	// 期限切れのまとめ掃除。**後者は長らく数えていなかった**ので、両方が
	// 同じ行に要る（#1845 のレビュー）。
	for _, f := range []string{`"evicted_since_miss":`, `"ttl_swept_since_miss":`} {
		if !strings.Contains(out, f) {
			t.Errorf("**遠い行に %s がありません。** 棚から消えたものを"+
				"「来ない」と読むので、同じ行で判定できないとこの行は"+
				"読めません。\n出力: %q", f, out)
		}
	}
	// ★**累計ではなく差分であること。** 累計だと、動き続けた端末では遠い昔の
	// 1 件で永久に非ゼロになり、「判定不能」と言い続ける（0 が証明にならない）。
	// この検査では窓のあいだに何も消えていないので、どちらも 0 のはず。
	if !strings.Contains(out, `"evicted_since_miss":0`) || !strings.Contains(out, `"ttl_swept_since_miss":0`) {
		t.Errorf("**何も消えていない窓なのに 0 になっていません。** 累計を"+
			"載せていると、0 であることがこの 1 件についての証明に"+
			"なりません。\n出力: %q", out)
	}
}

// 棚を満杯にして、期限切れのまとめ掃除を起こす。掃除した件数を返す。
//
// `fileActorTTL`（5 秒）と `fileOpMax`（8192）はどちらも const なので、
// **時間を待つ代わりに控えを過去の時刻で差し込む**。
func triggerTTLSweep(t *testing.T, stale int) uint64 {
	t.Helper()
	old := time.Now().Add(-10 * time.Second) // TTL(5s) より確実に古い
	// ★**余裕を 256 件足す。** 他の検査のワーカーが `takeFileOpNow` で控えを
	// 引くので、ちょうど上限ぶんだと「満杯にできていません」で落ちる。
	stale += 256
	fileOpMu.Lock()
	for i := 0; i < stale; i++ {
		fileOps[fileOpKey{kind: fileOpDelete, path: `\device\harddiskvolume1\stale\` + strconv.Itoa(i)}] =
			fileActorEntry{pid: uint32(1000 + i), at: old}
	}
	n := len(fileOps)
	fileOpMu.Unlock()
	if n < fileOpMax {
		t.Fatalf("棚を満杯にできていません（%d / %d）。掃除は上限に達したときだけ走ります", n, fileOpMax)
	}

	before := fileOpTTLSwept.Load()
	// 1 件書けば、上限に達しているので掃除が走る。
	recordFileOp(fileOpDelete, `\device\harddiskvolume1\sweep-trigger`, 9999, false)
	return fileOpTTLSwept.Load() - before
}

// ★★**満杯のときの期限切れの掃除を数えること。押し出しとは別の経路である。**
//
// `recordFileOp` は上限に達すると、まず TTL より古い控えを**まとめて消す**。
// この掃除は長らく `fileOpEvicted` を増やしておらず、**外から一切見えなかった**。
//
// ★**これが順 24 の計器を嘘にする。** 外れの 4 秒後に届いた控えは、10 秒の
// 時点で誰かが棚を満杯にすればこの掃除で消え（齢 6 秒 > TTL 5 秒）、30 秒後の
// 照会は `recorded_later_far=false` を `op_evicted`=0 のまま返す ——
// **遅れて来たものを「来ない」に数え替える**（#1845 のレビュー）。
func TestTheCapacityTriggeredTTLSweepIsCounted(t *testing.T) {
	setupFileOps(t)

	evictedBefore := fileOpEvicted.Load()
	swept := triggerTTLSweep(t, fileOpMax)

	if swept == 0 {
		t.Errorf("**期限切れのまとめ掃除が数えられていません。** 黙って消すと、"+
			"遠い照会（順 24）が「来なかった」と読みます —— 遅れて届いた控えが"+
			"消されたのに、`evicted_since_miss` も 0 のままになります。"+
			"（%d 件の古い控えを入れて満杯にしました）", fileOpMax)
	}
	// ★**押し出しとは別の経路であること。** 同じカウンタに足すと、
	// 「上限で溢れた」と「古いので掃いた」が区別できなくなる（#1731 の
	// 判断材料がそれだった）。
	if n := fileOpEvicted.Load() - evictedBefore; n != 0 {
		t.Errorf("**掃除で押し出しのカウンタが %d 増えました。** TTL の掃除は"+
			"押し出しではありません。混ぜると、棚の上限の議論（10 節・#1731）が"+
			"読めなくなります。", n)
	}
}

// ★★**近い照会より前に起きた消失も、遠い行に出ること。**
//
// これが #1845 のレビュー 2 件目の指摘。消失の基準値を**近い照会の中**で取ると、
// 外れから近い照会までの消失が**基準値に含まれて差分から消える**。
//
//	外れ +0.1 秒  控えが届く
//	外れ +2   秒  バースト中の押し出しで消える
//	外れ +3   秒  近い照会 → false。ここで基準値を取ると押し出しを含む
//	外れ +30  秒  遠い照会 → false・差分 0 ＝「来ない」に数えられる
//
// **到着を「来なかった」に数え替える**ので、この計器が存在する理由そのものを
// 壊す。基準値は外れの時点で取らなければならない。
//
// ★**近い照会を長く取る（4 秒）。** 消失を起こすのは外れの直後なので、
// 「近い照会より前」を保つのに 4 秒の余裕を使う。この機は 1 秒規模で止まる
// ことがあるが、4 秒は止まらない（25-4-a）。時間に依らせたくない所は
// `waitForNearLine` で順序を観測しているが、**ここだけは「近い照会より前」を
// 作る必要があり、観測では作れない**。
func TestALossBeforeTheNearCheckStillShowsInTheFarLine(t *testing.T) {
	buf := setupFarCheck(t)
	fileActorLateCheck, fileOpLateCheckFar = 4*time.Second, 5*time.Second
	const p = `C:\Users\test\lost-early.txt`
	key := lookupKeyFor(p)
	ntFor(t, p)

	noteFileOpMiss(fileOpDelete, key, p)
	// 外れの直後 ＝ 近い照会（4 秒）より十分前に、棚から消す。
	if swept := triggerTTLSweep(t, fileOpMax); swept == 0 {
		t.Fatal("掃除が起きていません（この検査の前提が崩れています）")
	}
	// 近い照会がまだ来ていないこと（来ていたらこの検査は何も測っていない）。
	if l, ok := lineFor(buf, `"recorded_later":`, key); ok {
		t.Fatalf("**近い照会が消失より先に来てしまいました。** この走行は"+
			"「近い照会より前の消失」を測れていません（機械が 4 秒止まった）。"+
			"\n行: %q", l)
	}

	far := waitForFarLine(t, buf, key)
	if strings.Contains(far, `"ttl_swept_since_miss":0`) {
		t.Errorf("**近い照会より前に起きた掃除が、遠い行の差分に出ていません。** "+
			"基準値を照会の中で取っていると、そこまでの消失が基準値に含まれて"+
			"差分から消えます。すると到着が「来ない」に数え替わります"+
			"（#1845 のレビュー 2 件目）。\n行: %q", far)
	}
}

// ★★**窓のあいだに棚から消えていたら、遠い行は「判定不能」を名乗ること。**
//
// これが #1845 のレビューの指摘そのもの。`recorded_later_far=false` を
// 「来なかった」と読める条件は、**その標本の窓のあいだに棚から何も消えて
// いないこと**である。消えていたなら、遅れて届いた控えが消された可能性を
// 否定できない。
func TestAFarLineReportsTheSweepThatHappenedInsideItsWindow(t *testing.T) {
	buf := setupFarCheck(t)
	const p = `C:\Users\test\swept-away.txt`
	ntFor(t, p)

	key := lookupKeyFor(p)
	noteFileOpMiss(fileOpDelete, key, p)
	// ★**近い照会が済んだのを見てから**掃除を起こす（時間で待たない）。
	waitForNearLine(t, buf, key)
	if swept := triggerTTLSweep(t, fileOpMax); swept == 0 {
		t.Fatal("掃除が起きていません（この検査の前提が崩れています）")
	}

	out := waitForFarLine(t, buf, key)
	if !strings.Contains(out, `"recorded_later_far":false`) {
		t.Errorf("控えが来ていないのに false になっていません。\n出力: %q", out)
	}
	if strings.Contains(out, `"ttl_swept_since_miss":0`) {
		t.Errorf("**窓のあいだに掃除が起きたのに ttl_swept_since_miss が 0 です。** "+
			"この false は「来ない」ではなく判定不能なのに、読み取りは"+
			"「来ない」に数えます（#1845 のレビューで指摘された経路）。\n出力: %q", out)
	}
}

// ★**近い照会で見えたものには、遠い行を出さないこと。**
//
// 出すと同じ 1 件が両方の箱に入り、「3 秒では見えなかったが来ていた」の件数が
// 近い照会で見えた分だけ膨らむ。遠い行の意味は**近い照会が外したものだけ**を
// 数えることにある。
func TestTheFarLineIsSkippedWhenTheNearCheckAlreadySawIt(t *testing.T) {
	buf := setupFarCheck(t)
	const p = `C:\Users\test\near-hit.txt`
	key := lookupKeyFor(p)
	ntFor(t, p) // NT パスを引けないホストではここで skip

	// ★★**外れる前に、少し未来の時刻で差し込む。** こうすれば (1) 棚には最初
	// から見えていて、(2) `at.After(missAt)` も成り立つので、「あとから来た
	// 控えが近い照会で見えた」が**スケジューラに関係なく決まる**。差し込む
	// 順序で作ると、止まったときに前後が入れ替わって落ちる（実測）。
	putOpShelfAt(fileOpDelete, key, 5151, time.Now().Add(500*time.Millisecond))
	noteFileOpMiss(fileOpDelete, key, p)

	near := waitForNearLine(t, buf, key)
	if !strings.Contains(near, `"recorded_later":true`) {
		t.Fatalf("近い照会が true になっていません（この標本の前提が崩れています）。\n行: %q", near)
	}
	// 遠い期限を**過ぎるまで**待って、それでも出ていないこと。
	// ★**鍵で絞る** —— 前の検査の遠い行がここへ漏れてくる（`lineFor`）。
	time.Sleep(fileOpLateCheckFar + 300*time.Millisecond)
	if out, ok := lineFor(buf, `"recorded_later_far":`, key); ok {
		t.Errorf("**近い照会で見えた 1 件に、遠い行まで出しています。** "+
			"同じ 1 件が両方の箱に入るので、「3 秒では見えなかったが来ていた」"+
			"の件数が膨らみます。\n出力: %q", out)
	}
}
