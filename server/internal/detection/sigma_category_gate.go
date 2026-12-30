package detection

import (
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/edr-platform/server/internal/metrics"
)

// categoryGateEnvVar は logsource.category ゲートの切り替えスイッチ（P4-9）。
//
// **既定は ON（2026-12-05 から Go 側も）。** 宣言カテゴリと両立しない
// イベント種別に当たった一致を捨てる。止めるのは明示的に `0` / `false` /
// `no` / `off` / `shadow` を渡したときだけ（数えるだけの shadow になる）。
//
// 捨てる判断は全件監査に基づく:
//
//   - ビルトイン 303 件 / DB ルール 2,297 件を、Sigma の AND 意味論
//     （セレクションの全フィールドがその種別で見えるときだけ一致しうる）で監査
//   - 対応表の漏れ 25 件は #970 で解消済み。**漏れたまま有効化すると、その
//     カテゴリのルールはどの種別とも両立せず一度も発火しなくなる**
//   - 追随を強制する検査 2 本（ビルトイン / rulepacks）が CI で走る
//
// ★**以前は Go の既定が OFF で、ON はルートの docker-compose.yml の
// `${EDR_SIGMA_CATEGORY_GATE:-1}` だけが作っていた**（#996、2026-09-04）。
// そのため compose を経由しない起動 —— `deploy/docker-compose.prod.yml`
// （オンサイトビルド）や Helm チャートはこの変数を配っておらず、**黙って
// shadow で動いていた**。検証 EC2 で 3 か月 ON のまま測り、捨てた一致に
// 真陽性が無いことを確かめたので（台帳 P4-9）、既定そのものを反転させた。
//
// それでも env var のまま残すのは、SigmaHQ から同期される約 1,958 件が
// リポジトリに無く CI で守れないため。想定外の取りこぼしが出たら、
// 再ビルドを待たずに戻せる必要がある —— EDR_SIGMA_DB_RULES と同じ理由。
const categoryGateEnvVar = "EDR_SIGMA_CATEGORY_GATE"

var (
	categoryGateOnce sync.Once
	categoryGateOn   bool
)

// categoryGateEnabled は、カテゴリ不一致の一致を実際に捨てるかを返す。
//
// 値は一度だけ読む。イベントごとに os.Getenv を叩くとホットパスに入るうえ、
// 「途中で挙動が変わる」ほうが運用上たちが悪い（前半と後半で別の製品になる）。
func categoryGateEnabled() bool {
	categoryGateOnce.Do(func() { categoryGateOn = categoryGateEnvSet() })
	return categoryGateOn
}

// categoryGateEnvSet は env var の解釈だけを行う。
//
// categoryGateEnabled から分けてあるのは、sync.Once がプロセス内で 1 回しか
// 走らず **検査から切り替えられない**ため。解釈を分けておけば、真偽の読み取り
// そのものは検査できる。
//
// **未設定・空・知らない値は ON。** OFF は明示した否定語だけ。逆（肯定語だけ
// ON）にすると、変数を配らない配備経路が黙って shadow に落ちる —— それが
// 2026-12-05 まで `deploy/docker-compose.prod.yml` と Helm で起きていた形。
func categoryGateEnvSet() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(categoryGateEnvVar))) {
	case "0", "false", "no", "off", "shadow":
		return false
	}
	return true
}

// recordCategoryGateSetting は、いまのゲート設定を指標とログに出す。
//
// **Start から切り出してあるのは、検査で製品と同じ経路を通せるようにするため。**
// 検査側で gauge を自分でセットして読み返すと、「常に 0 を報告する」ような
// 変異が生き残る —— 実際に一度その形で書いて、変異が殺せなかった。
//
// 戻り値は設定値。呼び出し側が続けて使えるように返す。
func recordCategoryGateSetting() bool {
	on := categoryGateEnabled()
	v := 0.0
	if on {
		v = 1
	}
	metrics.SigmaCategoryGateEnabled.Set(v)
	slog.Info("alert_pipeline: Sigma カテゴリゲートの設定",
		"env", categoryGateEnvVar, "enabled", on,
		"mode", map[bool]string{true: "有効（不一致の一致を捨てる）", false: "shadow（数えるだけ）"}[on])
	return on
}
