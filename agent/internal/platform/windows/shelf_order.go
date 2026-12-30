//go:build windows

package windows

// shelfOrder は棚（fileActors / fileOps）に入れた順を覚え、**最古の控えを
// 走査せずに**引けるようにする。
//
// ★**なぜ要るのか（2026-12-14、ENDPOINT-01、1.4.59）。** 満杯の棚へ 1 件入れる
// たびに、錠を握ったまま棚を 2 回全走査していた（期限切れ掃除＋最古探し）。
// これは ETW Kernel-File の**コールバックの中**で起きる。手元のベンチで
// 1 件 **約 535µs**（`BenchmarkRecordFileActorWhenFull`、監視ルート外を捨てる
// 側は約 1µs）—— 満杯のあいだ、消費スレッドは**毎秒 2,000 件弱しか
// 記録できない**。
//
// Amazon Inspector の SSM プラグイン（`rate(6 hours)`）が走るたびに、監視ルート
// 内の作成が毎秒数千件来て棚が満杯に張り付く（押し出しのピーク 4,300 件/秒）。
// 消費が詰まり、カーネルが**書く側で**イベントを捨てた: EDR-Agent-NamedPipe の
// `EventsLost` 477,637 件、すべてその 10 分間。
//
// この型は前から順に「入れた順＝時刻順」を持つ。`at` は同じ錠の下で
// `time.Now()` から付けるので、入れた順と時刻順は一致する。だから
//
//   - 期限切れは**必ず前に固まっている**（前から外していけば全部消せる）
//   - 最古は**先頭の生きている項目**
//
// 消された控え・上書きされた控えは列に残るが、`seq` が棚の中身と合わないので
// 「死んだ項目」として読み飛ばす（遅延削除）。列は詰め直しで上限を持つ。
type shelfOrder[K comparable] struct {
	q    []shelfOrderItem[K]
	head int
	seq  uint64
}

type shelfOrderItem[K comparable] struct {
	key K
	seq uint64
}

// push は key を最後尾に積み、その控えに付ける番号を返す（0 は使わない。
// 列を通さずに入れた控え —— 試験が棚へ直に書くもの —— は seq=0 になり、
// 列の項目とは決して一致しない）。
func (o *shelfOrder[K]) push(key K) uint64 {
	o.seq++
	o.q = append(o.q, shelfOrderItem[K]{key: key, seq: o.seq})
	return o.seq
}

// oldest は先頭の**生きている**項目を返す。死んだ項目はここで捨てる。
// live は「その鍵の控えが今も seq の番号で棚に在るか」。
func (o *shelfOrder[K]) oldest(live func(K, uint64) bool) (K, bool) {
	for o.head < len(o.q) {
		it := o.q[o.head]
		if live(it.key, it.seq) {
			return it.key, true
		}
		o.dropHead()
	}
	o.q, o.head = o.q[:0], 0
	var zero K
	return zero, false
}

// dropHead は先頭を 1 つ外す。oldest が返した項目を消したら呼ぶ。
func (o *shelfOrder[K]) dropHead() {
	var zero shelfOrderItem[K]
	o.q[o.head] = zero // 鍵（文字列）を GC に返す
	o.head++
	// 前に空いた分が半分を超えたら詰める（append が前の空きを使わないため）。
	if o.head > 64 && o.head*2 > len(o.q) {
		n := copy(o.q, o.q[o.head:])
		clearTail(o.q[n:])
		o.q, o.head = o.q[:n], 0
	}
}

// compact は死んだ項目を全部落とす。**列が棚の 2 倍を超えたときだけ**呼ぶ
// （同じ鍵の上書きや引き当てで死んだ項目は先頭に来るまで残るので、棚が満杯に
// ならない限り列は伸び続ける）。棚 1 杯ぶんの push に 1 回なので、1 件あたりは
// 定数。
func (o *shelfOrder[K]) compact(limit int, live func(K, uint64) bool) {
	if len(o.q)-o.head <= 2*limit+64 {
		return
	}
	n := 0
	for _, it := range o.q[o.head:] {
		if live(it.key, it.seq) {
			o.q[n] = it
			n++
		}
	}
	clearTail(o.q[n:])
	o.q, o.head = o.q[:n], 0
}

// len は列に残っている項目の数（死んだ項目も含む）。試験と計器のためのもの。
func (o *shelfOrder[K]) len() int { return len(o.q) - o.head }

func clearTail[T any](s []T) {
	var zero T
	for i := range s {
		s[i] = zero
	}
}
