package transport

import (
	"bytes"
	"fmt"
)

// ReplaceHead は、吐き出しで送れなかった先頭の記録（orig）を recs で書き直し、
// **元の記録がまだ先頭に残っているときだけ**それを ack する。ack したら true。
//
// ★Write → Ack(1) の 2 手に分けないこと（B12 と Codex の指摘、#2548）。退避が
// 上限近くだと Write は古い segment を追い出して場所を空ける
// （spool_evicted_batches に数える）。そこで元の記録ごと消えると、後の Ack(1) は
// **次の未送信の記録**を消し、どこにも数えない。逆順（Ack → Write）は、書けな
// かったときに元の記録を失う。
//
// 元の記録がまだ先頭かは 2 つで見る:
//   - 位置（head・headRec・segs[head] のポインタ）が書く前と同じ —— 書き直した
//     通そのものが先頭になった場合（前が全部追い出された）を外す。中身が同じこと
//     があるので、中身だけでは区別できない
//   - 先頭の記録の中身が orig と同じ —— 読んだ後・書く前に追い出された場合を外す
//
// どちらかが外れたら ack しない（元の記録は既に追い出されて数えられている）。
// 書けなかったら、書けた分を残して err を返す（元の記録は残る。重なり得るが
// 失わない）。書いた後に元の記録を読み返せなかったときも、外さずに err を返す
// （「もう先頭ではない」と「確かめられない」は別のこと）。buffer.go の Ack の n=1 と同じ処理をここに書いている —— Ack の
// 中身を変えたら、ここも合わせること。
func (rb *RingBuffer) ReplaceHead(orig []byte, recs [][]byte) (bool, error) {
	rb.mu.Lock()
	head, headRec, meta := rb.head, rb.headRec, rb.segs[rb.head]
	rb.mu.Unlock()

	for _, r := range recs {
		if err := rb.Write(r); err != nil {
			return false, err
		}
	}

	rb.mu.Lock()
	defer rb.mu.Unlock()
	if meta == nil || rb.head != head || rb.headRec != headRec || rb.segs[rb.head] != meta {
		return false, nil
	}
	if !rb.indexLocked(rb.head, meta) || rb.headRec >= meta.records {
		return false, nil
	}
	raw, err := rb.readSegment(rb.segmentPath(rb.head))
	if err != nil {
		return false, fmt.Errorf("書き直した後、元の記録を読み返せません: %w", err)
	}
	if rb.headRec >= len(raw) {
		return false, nil
	}
	plain, err := rb.decode(raw[rb.headRec])
	if err != nil {
		return false, fmt.Errorf("書き直した後、元の記録を読み返せません: %w", err)
	}
	if !bytes.Equal(plain, orig) {
		return false, nil
	}

	rb.headRec++
	rb.pending--
	if rb.headRec >= meta.records {
		rb.retireHeadLocked()
	}
	rb.saveCursorLocked()
	rb.shrinkIfDrained()
	return true, nil
}
