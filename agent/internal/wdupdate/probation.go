package wdupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ─── 保護観察 ─────────────────────────────────────────────────────────
//
// ## 塞ごうとしている穴
//
// `--selftest` が拾えるのは「起動できない」までである。**自己検査を通るが
// 監督ループで落ちる実体**は素通りする。据えたあとに落ちると、
//
//	systemd は 5 回・5 秒で見放し（StartLimitBurst）
//	→ 端末にウォッチドッグもエージェントも残らない。
//	（2026-09-27 に出荷 unit は StartLimitIntervalSec=0 にして見放さなく
//	した。それでも壊れた実体を RestartSec ごとに起こしては落とすだけ）
//	SCM は見放さない（3 段目の 60 秒を以降も繰り返す。#1233 で実測）が、
//	壊れた実体を 60 秒ごとに起こしては落とすだけで、監督は戻らない。
//
// 2026-09-10 に使い捨てサービスで実測した（設計メモ §9-C）。**据え付けから
// 5 秒**で端末が丸ごと監視外に落ち、しかも印は成功として消えているので
// 再試行もされず、失敗記録も書かれないので**誰にも報告されない**。
// 戻す材料 (`.bak`) は隣にあるのに、使う主体がいなかった。
//
// ## 誰が戻すのか
//
// **新しい実体自身**である。旧実体は `syscall.Exec` で消えており（Windows では
// SCM が起こし直すのは新しい方）、外から見ている者はいない。使えるのは
// 「**systemd / SCM が落ちた実体を起こし直す**」という性質だけで、そこに
// 起動回数の記録を挟むと、2 回目の起動で自分が新しく据えられたばかりだと
// 気づける。
//
// この形が拾えるのは「**起動はするが、しばらくして落ちる**」——
// まさに `--selftest` が拾えなかった形である。逆に、起動の最初期で落ちる実体は
// この検査に到達できない。**そこは拾えない**（`--selftest` が落とす側なので
// 二重には守られている）。

// ProbationMarker は「据えたばかりで、まだ信用していない」印。
//
// **エージェント側・staging 側のどの印とも別名にする。** 同じ dataDir に
// 並ぶので、名前が被ると別の処理が別の意味で読む。
const ProbationMarker = ".watchdog-probation"

// Probation は ProbationMarker の中身。
type Probation struct {
	// Backup は戻す先（据える前の実体の退避）。
	Backup string `json:"backup"`
	// SHA256 は据えた実体のダイジェスト。失敗記録に載せて、
	// 「どれを据えようとして落ちたか」をサーバから見えるようにする。
	SHA256  string `json:"sha256"`
	Version string `json:"version"`
	// InstalledAt は据えた時刻（人間のため）。
	InstalledAt string `json:"installed_at"`
	// Starts は据えてから数えた起動回数。**1 回目は据えた直後の起動**。
	Starts int `json:"starts"`
}

// ProbationPath は印の置き場。
func ProbationPath(dataDir string) string { return filepath.Join(dataDir, ProbationMarker) }

// ReadProbation は印を読む。**印が無いことは失敗ではない**ので (nil, nil) を返す
// （通常はこちらの経路しか通らない）。
func ReadProbation(dataDir string) (*Probation, error) {
	b, err := os.ReadFile(ProbationPath(dataDir)) // #nosec G304 -- dataDir 内の固定名
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p Probation
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("保護観察の印を解釈できません: %w", err)
	}
	if p.Backup == "" {
		// 戻す先が無い印は、あっても戻せない。**持っていると毎回同じ所で
		// 転ぶ**ので、壊れているものとして扱う。
		return nil, fmt.Errorf("保護観察の印に backup がありません")
	}
	return &p, nil
}

// WriteProbation は印を置く（更新も同じ）。
//
// **書けなかったら error を返す。** 黙って続けると、落ちても戻す主体が
// いない状態——この仕組みが無かった頃と同じ——に静かに戻る。
func WriteProbation(dataDir string, p *Probation) error {
	b, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("保護観察の印を作れません: %w", err)
	}
	if err := os.WriteFile(ProbationPath(dataDir), b, 0o644); err != nil { // #nosec G306 -- 印であって秘密ではない
		return fmt.Errorf("保護観察の印を書けません: %w", err)
	}
	return nil
}

// ClearProbation は保護観察を解く。
//
// 呼ぶのは 2 つの場合だけ:
//   - 新しい実体が生き延びた（信用した）
//   - 戻した（もう観察する相手がいない）
func ClearProbation(dataDir string) {
	_ = os.Remove(ProbationPath(dataDir))
}
