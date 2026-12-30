package behavioral

import (
	"errors"
	"testing"
)

// 信頼度は events_hourly で速く数え、しきい値に届かないときだけ events で数え直す。
//
// events_hourly は直近 3 日しか更新し直さないので、3 日以上オフラインだった端末が
// 後から送ったイベントは入らない。そのせいで信頼度がしきい値を割ると、
// CheckProcessAnomaly はその端末で判定しなくなる（PR #1775 のレビュー）。
func TestConfidenceWithFallback(t *testing.T) {
	const thr = 85

	t.Run("しきい値に届けば数え直さない", func(t *testing.T) {
		called := false
		got, err := confidenceWithFallback(90, thr, func() (int, error) { called = true; return 100, nil })
		if err != nil || got != 90 || called {
			t.Errorf("got=%d err=%v called=%v, want 90 / nil / 数え直さない", got, err, called)
		}
	})

	t.Run("届かなければ数え直して大きい方", func(t *testing.T) {
		// 後から届いた古いイベントが集計に入っておらず、速い方が低く出た形。
		got, err := confidenceWithFallback(40, thr, func() (int, error) { return 95, nil })
		if err != nil || got != 95 {
			t.Errorf("got=%d err=%v, want 95（events で数え直した方）", got, err)
		}
	})

	t.Run("数え直しても低ければ速い方のまま", func(t *testing.T) {
		got, err := confidenceWithFallback(40, thr, func() (int, error) { return 30, nil })
		if err != nil || got != 40 {
			t.Errorf("got=%d err=%v, want 40", got, err)
		}
	})

	t.Run("数え直しに失敗したら失敗を返す", func(t *testing.T) {
		// 分からないまま低い値を返すと、学習済みの端末を「学習不足」として黙らせる。
		want := errors.New("db down")
		if _, err := confidenceWithFallback(40, thr, func() (int, error) { return 0, want }); !errors.Is(err, want) {
			t.Errorf("err=%v, want %v", err, want)
		}
	})
}
