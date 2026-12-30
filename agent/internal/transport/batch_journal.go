package transport

// B13 (2): 受領待ちの journal。
//
// 受領待ち（inflight）はメモリ上にしか無いので、agent のプロセスが落ちると
// （kill -9・OOM・panic）、送ったが受領されていない通が退避にも残らず失われる。
// そこで、受領待ちに入れる通を**同じ順で**別の小さな退避（journal。中身は
// RingBuffer）にも書き、受領された分だけ先頭から外す。次に起きたとき
// （UseInflightJournal）、journal に残っていた通を送り直しの印つきで本来の
// 退避へ移す。サーバは印の立った通を ID で照合するので、届いていた分は二重に
// 入らない。
//
// ★本来の退避（buffer/）の形式・読み出しは変えない。journal は兄弟の
// ディレクトリ（buffer-inflight/）に置く（buffer/ の中に置くと、空になったときの
// 作り直し shrinkIfDrained が消す）。
//
// ★順番が命。journal の記録と、受領待ちの「journal に書いた通」は同じ順に
// 並んでいなければならない（Ack は先頭から何通、としか言えない）。だから書くのは
// inflight.add の錠の中、外すのは inflight が手放した数だけ。journal に書けな
// かった通は印を付けて数えない（journaled=false）。
//
// ★書くのは Send の成功の直後（Send の前ではない）。前に書くと、Send が失敗した
// 通の記録を journal から外せない（先頭からしか外せない）。Send が返ってから
// journal に書くまでの間（同じ錠の中の数行）に落ちたら、その 1 通は失う。
// RingBuffer は fsync しないので、OS ごと落ちた場合も守らない。

import (
	"fmt"
	"log/slog"

	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// inflightJournalMaxMB は journal の容量の上限。受領待ちの上限
// （maxInflightBytes = 64 MiB）より大きくして、journal が自分で古い記録を
// 追い出さないようにする（追い出すと順番がずれる）。
const inflightJournalMaxMB = 128

// UseInflightJournal は受領待ちの journal を使い始める。接続する前に呼ぶこと。
// journal に前の回の通が残っていれば（落ちた）、送り直しの印つきで退避へ移す。
//
// ★移し切れなかったら、この回は journal を使わない（Codex の指摘、#2548）。
// 残りがある journal に新しい通を足すと、受領のたびに外すのは**先頭の古い
// 残り**になり、移すはずだった通が送られないまま消える。残りは次に起きたとき
// もう一度移す。この回は落ちたときの保護が無いだけになる。そのことは err で返す
// （呼び手が記録する）。
func (c *GRPCClient) UseInflightJournal(j *RingBuffer) error {
	if j == nil {
		return nil
	}
	moved, lost := 0, 0
	for {
		raws, err := j.ReadBatch(64)
		if err != nil {
			return fmt.Errorf("前の回の残りを読めません: %w", err)
		}
		if len(raws) == 0 {
			break
		}
		for _, raw := range raws {
			var b v1.EventBatch
			if err := protojson.Unmarshal(raw, &b); err == nil {
				ensureBatchID(&b)
				markResend(&b)
				if err := c.bufferBatch(&b); err != nil {
					// 退避に書けない。journal に残したまま止める（次に起きたときに
					// もう一度移す）。
					return fmt.Errorf("前の回の残りを退避へ移せません（移せた分 %d 通）: %w", moved, err)
				}
				moved++
			} else {
				lost++
			}
			j.Ack(1)
		}
	}
	if moved > 0 || lost > 0 {
		slog.Warn("前の回で受領されないまま終わった通を退避へ移しました（送り直します）",
			"batches", moved, "unreadable", lost)
	}
	c.journal.Store(j)
	return nil
}

// journalWrite は受領待ちに入れる通を journal に書く。書けたら true。
// inflight.add の錠の中から呼ばれる（順番を受領待ちと揃えるため）。
func (c *GRPCClient) journalWrite(b *v1.EventBatch) bool {
	j := c.journal.Load()
	if j == nil {
		return false
	}
	data, err := protojson.Marshal(b)
	if err == nil {
		err = j.Write(data)
	}
	if err != nil {
		slog.Warn("受領待ちの通を journal に書けませんでした（この通は agent が落ちると失われます）", "error", err)
		return false
	}
	return true
}

// journalRelease は受領待ちが手放した通のうち、journal に書いた数だけ外す。
func (c *GRPCClient) journalRelease(n int) {
	if j := c.journal.Load(); j != nil && n > 0 {
		j.Ack(n)
	}
}

// journalWriter は新しい受領待ちに渡す書き手。journal を使っていなければ nil。
func (c *GRPCClient) journalWriter() func(*v1.EventBatch) bool {
	if c.journal.Load() == nil {
		return nil
	}
	return c.journalWrite
}

// NewInflightJournal は受領待ちの journal を開く。鍵は本来の退避と同じものを
// 渡す（中身は同じ通）。dir は本来の退避（buffer/）の兄弟にすること。
func NewInflightJournal(dir string, key []byte) (*RingBuffer, error) {
	if key == nil {
		return NewRingBuffer(dir, inflightJournalMaxMB)
	}
	return NewEncryptedRingBuffer(dir, inflightJournalMaxMB, key)
}
