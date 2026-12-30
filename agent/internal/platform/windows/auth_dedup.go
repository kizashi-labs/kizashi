// auth_dedup.go — ポーリング経路が同じイベントを再送しないための状態。
//
// auth_query.go / auth_parse.go / auth_report.go と同じ理由でビルドタグを
// 付けていない。ポーリング本体 (auth_collector.go の run) は windows タグ配下で
// Linux CI から一度もコンパイルされないため、そこに判定を置くと、**実機の DB を
// 数えるまで誰にも見えない**。実際にそうなった (下記)。
//
// # なぜ要るのか (2026-10-08 実測、検証端末 WIN-ENDPOINT-02)
//
// ポーリング経路の端末が送った auth イベント 38,488 行のうち、相異なる
// (時刻, ユーザー, 操作) は **7 件**だった。重複率 100%。1 件のログオフが
// 23,498 回、別の 1 件が 13,893 回、サーバに届いていた。購読経路の端末
// (ENDPOINT-01 258,156 行) と Linux (130,629 行) はどちらも重複 0.0% である。
//
//	仕組み: run() は lastSeen を直近イベントの時刻へ進め、queryAuthEvents は
//	窓を time.Since(lastSeen)+2000ms で引き直す。時刻 T のイベントは
//	(now-T) <= (now-T)+2000 となり **常に再マッチする**。より新しいイベントが
//	来るまで、10 秒ごとに永久に再送される。
//
// 反復数が裏付けになっている。13,893 回は 10-06 14:16 から agent 再起動
// (10-08 04:56) までの期待ポーリング回数 13,920 と誤差 0.2% で一致する。
//
// # なぜ放置できないのか
//
// 詰まったのがログオフだったので表面化しなかった。**4625 なら誤検知になる。**
// 1 回の失敗ログオンが 5 分で 30 回に膨らみ、AuthAttackScorer の閾値を越える。
// auth_parse.go が 4648 について記録している「存在しないアカウントへの失敗から
// severity 8 の『アカウント侵害』が捏造された」のと同じ形である。
//
// # 直し方
//
// 窓そのものは残す (時計のずれと poll のゆらぎに対する余裕であり、削ると
// 取りこぼす)。代わりに Security ログ自身が持つ EventRecordID で、送った
// ものを覚えておく。EventRecordID はチャネル内で単調increasingな記録番号で、
// 同じイベントを二度掴んだことを確実に見分けられる唯一の値である
// (AuthEvent.ID は parseAuthEvent が毎回新しい UUID を振るので使えない——
//  だからサーバ側の重複排除もこれを止められなかった)。

package windows

import "time"

// authSeenRetention は送信済み記録を覚えておく長さ。
//
// 通常の窓は 12 秒ほどだが、イベントが途絶えると lastSeen が進まないため窓は
// 際限なく伸びる。buildAuthQuery 側で上限を掛けてあるので、その上限より長く
// 覚えておけば取りこぼしも二重送信も起きない。
const authSeenRetention = authQueryMaxWindow + 5*time.Minute

// authSeen は「この記録番号はもう送った」を覚えている。
//
// ゼロ値では使えない。newAuthSeen を使うこと。
type authSeen struct {
	sent map[uint64]time.Time
}

func newAuthSeen() *authSeen {
	return &authSeen{sent: make(map[uint64]time.Time)}
}

// shouldDeliver は、この記録を今回送ってよいかを答え、送るなら覚える。
//
// hasID が false (EventRecordID を読めなかった) のときは **送る**。記録番号が
// 無いことを理由にイベントを捨てるのは、重複より悪い——T1110 の入力が欠ける。
// 重複は数が増えるだけだが、欠落は検知が起きない。
func (s *authSeen) shouldDeliver(recordID uint64, hasID bool, now time.Time) bool {
	if !hasID {
		return true
	}
	if _, dup := s.sent[recordID]; dup {
		return false
	}
	s.sent[recordID] = now
	return true
}

// prune は保持期間を過ぎた記録を落とす。クエリの窓より長く持っていれば、
// 落としたものが再び窓に入ることはない。
func (s *authSeen) prune(now time.Time) {
	cutoff := now.Add(-authSeenRetention)
	for id, at := range s.sent {
		if at.Before(cutoff) {
			delete(s.sent, id)
		}
	}
}

// size は保持件数。メモリが無制限に伸びていないことを検査するために使う。
func (s *authSeen) size() int { return len(s.sent) }
