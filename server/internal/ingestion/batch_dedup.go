package ingestion

// 送り直された通の重なりを落とす（B13 (1)）。
//
// agent は受領通知が届く前にストリームが切れた通を退避へ戻して送り直す
// （agent/internal/transport/batch_ack.go）。サーバが既に保存していた通なら
// 二重に入る。agent は各通に一意の ID を EventBatch.sequence_id に載せる:
//
//	bit 63  transport が付けた ID の印（古い agent の番号には立たない）
//	bit 62  「届いていたかもしれない」印（送り直した通にだけ立つ）
//	下位 62 ビット  乱数の ID（送り直しても変わらない）
//
// **照合するのは bit 62 の立った通だけ。** ふだんの通は覚えるだけで、照合の
// 費用を払わない。重なりが起き得るのは「処理したが受領数が届かなかった通」
// だけで、それは必ず送り直しの印を持って戻ってくる。
//
// ★覚える場所は 2 段:
//
//	メモリ（agent ごとに直近 4096 通）  同じプロセスへの再接続。半開きの古い
//	                                    ストリームがまだ終わっていなくても効く
//	DB（ingest_batch_ids、7 日）        ingestion の再起動・別の台への再接続。
//	                                    ストリームの終わりに、そのストリームで
//	                                    処理した通の末尾 4096 件をまとめて書く
//
// 1 通ごとに DB へ書かないのは、通が端末ごとに 500ms 間隔で来るから（1 台で
// 1 日 17 万行）。受領数が届かないのはストリームの末尾だけなので、末尾を
// 終わりに書けば足りる。
//
// ★守れないもの: ingestion が異常終了した（kill -9・OOM）ときはストリームの
// 終わりの書き込みが走らないので、その末尾は二重に入り得る。events に一意制約は
// 付けない（ハイパーテーブルの圧縮と両立しない・既存の行に重複がある）。

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/safego"
)

const (
	batchIDAssigned uint64 = 1 << 63
	batchIDResend   uint64 = 1 << 62

	// recentBatchIDs は agent ごと・ストリームごとに覚える通の数。agent の
	// 受領待ちの上限（maxInflightBatches）と同じにしてある —— 受領数が届かずに
	// 送り直され得るのは、多くてもこの数まで。
	recentBatchIDs = 4096

	// batchIDRetention はストリームの末尾（受領数が届かずに送り直され得る分）を
	// DB に残す期間。端末が長く繋がらなかった後に送り直す分まで覆う。
	batchIDRetention = 7 * 24 * time.Hour

	// midStreamIDKeep はストリームの途中で書き足した ID を残す期間。途中の分は
	// 別の台へ繋ぎ直す間（半開きにサーバが気づくまで、分の単位）だけ要る。
	// 全部を 7 日残すと、端末 1 台で 1 日約 17 万行ずつ積もる（Codex の指摘）。
	// 末尾として書き直した分は batchIDRetention まで延びる（GREATEST）。
	midStreamIDKeep = time.Hour

	// batchIDWriteTimeout は ID を DB へ書く 1 回の上限。DB が詰まっても本体の
	// ループと停止を止めない（Codex の指摘）。書けなければ二重に入り得るだけ。
	batchIDWriteTimeout = 5 * time.Second

	// batchIDPruneEvery は、ストリームの途中で期限切れの行を消す間隔。
	batchIDPruneEvery = 5 * time.Minute
)

// splitBatchID は sequence_id から ID と印を取り出す。eligible が false の通
// （古い agent・ID を付ける前の版の退避）は照合も記録もしない。
func splitBatchID(seq uint64) (id int64, eligible, resend bool) {
	if seq&batchIDAssigned == 0 {
		return 0, false, false
	}
	return int64(seq &^ (batchIDAssigned | batchIDResend)), true, seq&batchIDResend != 0
}

// batchIDRing は agent 1 台ぶんの直近の ID。
type batchIDRing struct {
	// proc は同じ agent の「照合 → 保存 → 記録」をストリーム間で直列にする
	// （Codex の指摘、#2548）。保存は切断から切り離した ctx で続くので、古い
	// ストリームが保存している最中に端末が繋ぎ直して同じ通を送り直すと、
	// 記録より先に照合が走って両方が保存する。同じストリームの中は元から
	// 順番なので、待つのはストリームが重なった間だけ。
	// 錠の順は streamTail → proc（停止の tryLock は streamTail だけを取る）。
	proc  sync.Mutex
	refs  int // その agent のストリームの数。Server.ringsMu の下で読み書きする
	mu    sync.Mutex
	set   map[int64]struct{}
	order []int64
	next  int
}

func (r *batchIDRing) add(id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.set == nil {
		// 先に 4096 件分を取らない。端末ごとに持つので、通の少ない端末の分まで
		// 大きくしない。
		r.set = make(map[int64]struct{})
	}
	if _, ok := r.set[id]; ok {
		return
	}
	if len(r.order) < recentBatchIDs {
		r.order = append(r.order, id)
	} else {
		delete(r.set, r.order[r.next])
		r.order[r.next] = id
		r.next = (r.next + 1) % recentBatchIDs
	}
	r.set[id] = struct{}{}
}

func (r *batchIDRing) has(id int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.set[id]
	return ok
}

// acquireBatchRing はストリームの始まりに agent の照合リングを取る。同じ agent の
// ストリームが重なっている間は同じリングを共有する（proc の錠も）。
func (s *Server) acquireBatchRing(agentID string) *batchIDRing {
	s.ringsMu.Lock()
	defer s.ringsMu.Unlock()
	if s.rings == nil {
		s.rings = map[string]*batchIDRing{}
	}
	r := s.rings[agentID]
	if r == nil {
		r = &batchIDRing{}
		s.rings[agentID] = r
	}
	r.refs++
	return r
}

// releaseBatchRing はストリームの終わり（末尾の ID を DB に書いた後）に呼ぶ。
// その agent のストリームが無くなったらリングを外す —— 外さないと、一度
// 繋いだ端末の分がプロセスが終わるまで残る（Codex の指摘、#2548）。外した
// 後の送り直しは DB（ingest_batch_ids）で照合する。
func (s *Server) releaseBatchRing(agentID string, r *batchIDRing) {
	s.ringsMu.Lock()
	defer s.ringsMu.Unlock()
	r.refs--
	if r.refs <= 0 && s.rings[agentID] == r {
		delete(s.rings, agentID)
	}
}

func (s *Server) batchRingCount() int {
	s.ringsMu.Lock()
	defer s.ringsMu.Unlock()
	return len(s.rings)
}

// batchAlreadyStored は送り直しの印が立った通を照合する。DB に聞けなかった
// ときは error を返す。「保存していない」と同じ値で答えると、照合できずに
// 二重に入り得た通が、照合して保存していなかった通と区別できない。
// どうするか（失うより重なる方を選んで保存し、数える）は呼び手が決める。
func (s *Server) batchAlreadyStored(ctx context.Context, ring *batchIDRing, agentID string, id int64) (bool, error) {
	if ring != nil && ring.has(id) {
		return true, nil
	}
	if s.pool == nil {
		return false, nil
	}
	var found bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM ingest_batch_ids WHERE agent_id = $1::uuid AND batch_id = $2)`,
		agentID, id).Scan(&found)
	return found, err
}

// resentBatchAlreadyStored は batchAlreadyStored を呼び、照合できなかったら
// 保存する側（false）に倒して数える。失うより重なる方を選ぶ。
func (s *Server) resentBatchAlreadyStored(ctx context.Context, ring *batchIDRing, agentID string, id int64) bool {
	stored, err := s.batchAlreadyStored(ctx, ring, agentID, id)
	if err != nil {
		metrics.IngestionResentBatchLookupFailures.Inc()
		slog.Warn("送り直された通を照合できませんでした（保存します。二重に入り得ます）",
			"agent", agentID, "error", err)
	}
	return stored
}

// streamBatchIDs はストリーム 1 本で処理した通の末尾。終わりに DB へ書く。
type streamBatchIDs struct {
	ids  []int64
	next int
}

func (t *streamBatchIDs) add(id int64) {
	if len(t.ids) < recentBatchIDs {
		t.ids = append(t.ids, id)
		return
	}
	t.ids[t.next] = id
	t.next = (t.next + 1) % recentBatchIDs
}

// streamTail はストリーム 1 本の末尾と、それを書くための排他。
//
// 受信の goroutine は 1 通の処理（保存と末尾への追加）の間これを持つ。停止
// （SIGTERM）のとき handler は**処理中の通が終わるのを待ってから**末尾を書き、
// それから返る —— GracefulStop は handler しか待たないので、受信の goroutine の
// 終わりに書くだけだと、書く前にプロセスが終わり得る（#2548 への Codex の指摘）。
type streamTail struct {
	proc chan struct{} // 容量 1 の錠。待ちに上限を付けられるように chan にしてある
	ids  streamBatchIDs
	// fresh は前に DB へ書いてから処理した通の ID。本体のループが数秒ごとに
	// 書き足す（midStreamBatchIDFlush）。
	fresh []int64
	// flushing は途中の書き足しが走っている間 true（1 本ずつ）。
	flushing atomic.Bool
	// lastPrune は途中で期限切れの行を消した時刻（書き足しの goroutine だけが触る）。
	lastPrune time.Time
	stopped   bool // 停止で書き終えた。以後の通は処理しない（受領数を返していないので agent が送り直す）
	flushed   bool
}

func newStreamTail() *streamTail { return &streamTail{proc: make(chan struct{}, 1)} }

func (t *streamTail) lock()   { t.proc <- struct{}{} }
func (t *streamTail) unlock() { <-t.proc }

func (t *streamTail) tryLock(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case t.proc <- struct{}{}:
		return true
	case <-timer.C:
		return false
	}
}

// shutdownTailWait は停止のとき処理中の通を待つ上限。DB が詰まっていても
// 停止そのものは止めない（上限を過ぎたら書かずに返す。二重に入り得るだけ）。
const shutdownTailWait = 10 * time.Second

// flushTail は末尾を一度だけ書く。呼び手が錠を持っていること。
func (s *Server) flushTail(ctx context.Context, agentID string, t *streamTail) {
	if t.flushed {
		return
	}
	t.flushed = true
	s.rememberStreamBatches(ctx, agentID, &t.ids)
}

// midStreamBatchIDFlush は、ストリームの途中で新しい ID を DB へ書き足す間隔。
//
// ★ingestion を複数台にした構成のため（Codex の指摘、#2548）。端末が別の台へ
// 繋ぎ直したとき、古い側のストリームはしばらく終わらない（半開き。サーバが
// 気づくまで分の単位で掛かる）。終わりにしか書かないと、その間の送り直しは
// 別の台から見えず二重に入る。数秒ごとに書けば、窓はこの間隔まで縮む。
// 通ごとに書かないのは、端末ごとに約 500ms 間隔で来るから（1 台で 1 日 17 万行）。
// 5 秒なら端末 1 台あたり 1 文／5 秒。
const midStreamBatchIDFlush = 5 * time.Second

func (s *Server) batchIDFlushInterval() time.Duration {
	if s.batchIDFlushEvery > 0 {
		return s.batchIDFlushEvery
	}
	return midStreamBatchIDFlush
}

// flushFreshBatchIDs は前に書いてから処理した通の ID を DB へ書き足す。処理中の
// 通があれば待たずに次の回へ回す（本体のループを DB の遅さで止めない）。
// 書けなくても、末尾はストリームの終わりにまとめて書き直す。
//
// ★本体のループで DB を待たない（Codex の指摘）。書くのは別の goroutine で、
// 1 本ずつ、1 回 batchIDWriteTimeout まで。DB が詰まっている間は書き足しが
// 止まるだけで、受領数・コマンド・keepalive の送信と停止の監視は続く。
func (s *Server) flushFreshBatchIDs(ctx context.Context, agentID string, t *streamTail) {
	if !t.flushing.CompareAndSwap(false, true) {
		return // 前の回がまだ書いている。fresh は次の回にまとめる
	}
	select {
	case t.proc <- struct{}{}:
	default:
		t.flushing.Store(false)
		return
	}
	ids := t.fresh
	t.fresh = nil
	t.unlock()
	safego.Go("ingestion.batchIDs.flush", func() {
		defer t.flushing.Store(false) // panic でも戻す（戻らないと以後の書き足しが止まる）
		wctx, cancel := context.WithTimeout(ctx, batchIDWriteTimeout)
		defer cancel()
		if len(ids) > 0 {
			s.insertBatchIDs(wctx, agentID, ids, midStreamIDKeep)
		}
		if time.Since(t.lastPrune) >= batchIDPruneEvery {
			t.lastPrune = time.Now()
			s.pruneBatchIDs(wctx, agentID)
		}
	})
}

// pruneBatchIDs はその端末の期限切れの行を消す。
func (s *Server) pruneBatchIDs(ctx context.Context, agentID string) {
	if s.pool == nil || s.batchIDSink != nil {
		return
	}
	if _, err := s.pool.Exec(ctx,
		`DELETE FROM ingest_batch_ids WHERE agent_id = $1::uuid AND keep_until < now()`,
		agentID); err != nil {
		slog.Warn("期限切れの通の ID を消せませんでした", "agent", agentID, "error", err)
	}
}

// insertBatchIDs は ID を DB（ingest_batch_ids）へ書く。keep はその行を残す
// 期間で、既にある行は長い方に延ばす。書けたら true。
//
// ★ID は DISTINCT してから渡す（Codex の指摘）。ON CONFLICT DO UPDATE は同じ文で
// 同じ行を 2 度更新できず、21000 で文ごと落ちる（一緒の ID も書かれない）。
// 同じ通が 1 本のストリームで 2 度来ることはある（journal から退避へ移した後、
// journal から外す前に agent が落ちた）。
func (s *Server) insertBatchIDs(ctx context.Context, agentID string, ids []int64, keep time.Duration) bool {
	if s.batchIDSink != nil {
		s.batchIDSink(agentID, append([]int64(nil), ids...))
		return true
	}
	if s.pool == nil {
		return false
	}
	if _, err := s.pool.Exec(ctx,
		`INSERT INTO ingest_batch_ids (agent_id, batch_id, keep_until)
		 SELECT $1::uuid, x, now() + make_interval(secs => $3)
		   FROM (SELECT DISTINCT unnest($2::bigint[]) AS x) u
		 ON CONFLICT (agent_id, batch_id)
		 DO UPDATE SET keep_until = GREATEST(ingest_batch_ids.keep_until, EXCLUDED.keep_until)`,
		agentID, ids, keep.Seconds()); err != nil {
		metrics.BackgroundFailed("ingest_batch_ids", err,
			"処理した通の ID を記録できませんでした（再接続先で二重に入り得ます）", "agent", agentID)
		return false
	}
	return true
}

// rememberStreamBatches はストリームの終わりに、そこで処理した通の末尾を DB に
// 書く（別の台・再起動後の照合のため）。古い分は同じ端末について消す。
// 失敗してもストリームの結果は変えない（二重に入り得るだけ）。
func (s *Server) rememberStreamBatches(ctx context.Context, agentID string, t *streamBatchIDs) {
	if t == nil || len(t.ids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*batchIDWriteTimeout)
	defer cancel()
	if !s.insertBatchIDs(ctx, agentID, t.ids, batchIDRetention) {
		return
	}
	s.pruneBatchIDs(ctx, agentID)
}
