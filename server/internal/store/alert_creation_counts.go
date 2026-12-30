package store

import (
	"context"
	"time"
)

// CountCreatedRecently は、直近 `window` に **DB へ入った** アラートを
// 深刻度ごとに数える。返す鍵は深刻度の数値。
//
// なぜ DB 側で数えるか: アラートを作る経路は 29 ファイルに散っている
// （生 SQL の `INSERT INTO alerts` ＋ store.SaveAlert）。Go 側で数えると
// 一部だけを数えた「total」になり、**空のグラフより、それらしい値の出る
// 間違ったグラフのほうが高くつく**。行そのものを数えれば経路に依らない。
//
// なぜ `created_at` ではなく `ingested_at` か: created_at はこの製品が
// 行を作った時刻とは限らない。Wazuh 取り込みは payload.Timestamp を
// そのまま created_at に入れるので、溜まっていたアラートが後から届くと
// created_at は過去になる。ingested_at は DB の既定値なので、入れた側が
// 何を渡しても動かない（migration 527）。
//
// なぜカーソルを持たないか: トランザクションの中の INSERT は、時刻が
// 小さくてもコミットは後になる。時刻でカーソルを進めると、**まだ見えて
// いないのに窓を過ぎた行**を永久に落とす。毎回数え直せばその穴は無い
// （窓より長いトランザクションの分だけ、その回の値が小さく出る）。
//
// 列が入る前からある行は ingested_at が NULL で、窓に入らない。
func (s *AlertStore) CountCreatedRecently(ctx context.Context, window time.Duration) (map[int]int, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT severity, COUNT(*)
		FROM alerts
		WHERE ingested_at IS NOT NULL
		  AND ingested_at >= now() - $1::interval
		GROUP BY severity`, window.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[int]int)
	for rows.Next() {
		var sev, n int
		if err := rows.Scan(&sev, &n); err != nil {
			return nil, err
		}
		out[sev] = n
	}
	return out, rows.Err()
}
