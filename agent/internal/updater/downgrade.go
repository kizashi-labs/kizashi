package updater

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ─── ダウングレード（旧版すり替え）の拒否 ──────────────────────────────
//
// 署名を入れても**版を下げる更新は署名で止まりません**。攻撃者が過去に正規署名
// されたマニフェストとバイナリ一式を丸ごと再生できる場合、署名は本物なので検証を
// 通り、既知の脆弱性を持つ版へ戻されます（台帳 P1-9 残1）。**鍵を盗む必要すら
// ありません** —— 一度公開されたものを取っておくだけで成立します。
//
// そこで端末側で版の単調増加を要求します。判断を端末に置くのは、**サーバが
// 攻撃者の手にある場合を想定している**からです。サーバ側の検査は、その前提では
// 何も保証しません。
//
// ## 正当なロールバックはどう通すか
//
// 「低い版は常に拒否」だと、悪い版を配ってしまったときに遠隔で戻せなくなります
// （端末ごとに再インストールが要る）。そこで**マニフェスト自身が降格を許可**する
// 形にしました:
//
//	"allow_downgrade": true,
//	"downgrade_not_after": "2026-09-30T00:00:00Z"
//
// この 2 つは署名の対象（release.json の中身）なので、攻撃者は付けられません。
// そして**過去のマニフェストにはこのフラグが無い**ので、再生攻撃は落ちます。
//
// 残るのは「一度発行した降格許可そのものの再生」です。これは期限で縛ります ——
// `downgrade_not_after` を過ぎた降格許可は無効なので、窓は運用者が決めた長さに
// 限定されます。**期限のない降格許可は受け付けません**（期限なしを許すと、一度
// 出した許可が永久に再生可能な鍵になります）。
//
// ## 版が読めないとき
//
// 自分の版が semver として読めないとき（`dev` ビルドなど）は**通します**。ここで
// 止めると開発ビルドが更新できなくなる一方、自分の版は攻撃者が操作できる値では
// ないので、通しても攻撃面は増えません。マニフェスト側の版が読めないときは
// **止めます** —— そちらは攻撃者が選べる値です。

// ErrDowngradeRefused is returned when the signed manifest would move this agent
// to an older version without a valid, unexpired downgrade permission.
type ErrDowngradeRefused struct {
	Current string
	Offered string
	Reason  string
}

func (e *ErrDowngradeRefused) Error() string {
	return fmt.Sprintf("更新を中止しました（版の降格）: 現在 %s に対しマニフェストは %s です（%s）",
		e.Current, e.Offered, e.Reason)
}

// checkNotADowngrade reports whether applying m is allowed from currentVersion.
func checkNotADowngrade(m *ReleaseManifest, currentVersion string, now time.Time) error {
	offered, err := parseSemver(m.Version)
	if err != nil {
		return &ErrDowngradeRefused{
			Current: currentVersion, Offered: m.Version,
			Reason: fmt.Sprintf("マニフェストの版を解釈できません: %v", err),
		}
	}
	// 自分の版が semver として読めないとき（`dev` ビルド等）は判断材料が無いので通す。
	// **ここは「解析に失敗した」ではなく「比較できる版を持っていない」という状態**で、
	// 上へ返すべき失敗ではない（自分の版は攻撃者が選べる値ではない）。
	cur, comparable := comparableVersion(currentVersion)
	if !comparable {
		return nil
	}
	if compareSemver(offered, cur) >= 0 {
		return nil
	}

	if !m.AllowDowngrade {
		return &ErrDowngradeRefused{
			Current: currentVersion, Offered: m.Version,
			Reason: "このマニフェストは降格を許可していません",
		}
	}
	if m.DowngradeNotAfter == nil {
		return &ErrDowngradeRefused{
			Current: currentVersion, Offered: m.Version,
			Reason: "降格許可に期限がありません",
		}
	}
	if !now.Before(*m.DowngradeNotAfter) {
		return &ErrDowngradeRefused{
			Current: currentVersion, Offered: m.Version,
			Reason: fmt.Sprintf("降格許可は %s に失効しています",
				m.DowngradeNotAfter.UTC().Format(time.RFC3339)),
		}
	}
	return nil
}

// comparableVersion reports this agent's own version and whether it is something
// we can compare at all.
func comparableVersion(v string) ([3]int, bool) {
	out, err := parseSemver(v)
	return out, err == nil
}

// parseSemver は "v1.4.13" / "1.4.13" を [major, minor, patch] にします。
// `-rc1` などの接尾辞は落とします（server/internal/updater/poller.go の
// parseSemver と同じ規則。モジュールが別なので実装は分かれます）。
func parseSemver(v string) ([3]int, error) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return [3]int{}, fmt.Errorf("3 つの数値が要ります (%q)", v)
	}
	var out [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return [3]int{}, fmt.Errorf("%d 番目 (%q): %w", i, p, err)
		}
		if n < 0 {
			return [3]int{}, fmt.Errorf("%d 番目 (%q) が負です", i, p)
		}
		out[i] = n
	}
	return out, nil
}

func compareSemver(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		switch {
		case a[i] > b[i]:
			return 1
		case a[i] < b[i]:
			return -1
		}
	}
	return 0
}
