package notification

import (
	"log/slog"
	"time"

	"github.com/edr-platform/server/internal/metrics"
)

// circuit.go — 失敗し続けるチャンネルへの送信を、一定回数で自動的に止める。
//
// # なぜ要るのか（2026-09-03 に検証環境で実際に起きたこと）
//
// メール通知の資格情報が誤ったまま有効になっていた。通知経路の配線を直して
// SMTP サーバに届くようになった結果、こうなった:
//
//	535 authentication failed  ×14  （アラートのたび、約 2 分おきに再試行）
//	 ↓
//	202.181.97.49:587 が完全に無応答（i/o timeout）
//
// 同じホストから smtp.gmail.com:587 には繋がり、DNS も正常。**拒否ではなく
// 無応答**で、これは fail2ban 等による送信元 IP のブロックの形である。
// つまり **設定を間違えた通知チャンネルが、利用者自身のメールサーバから
// 自分の IP を締め出した。**
//
// 再試行に上限が無いこと自体が欠陥だった。商用環境で同じことが起きれば、
// EDR の設定ミスが顧客のメール基盤へのアクセスを失わせる。
//
// # 作り
//
// チャンネルごとの遮断器。連続失敗が openAfterFailures に達したら、その
// チャンネルへの送信をやめる（open）。冷却が明けたら 1 回だけ試す
// （half-open）。通れば元に戻し、また落ちたら冷却を倍にして開き直す。
//
// **完全に止めっぱなしにはしない。** 一時的な障害（相手の再起動、瞬断）で
// 永久に通知を失うほうが、無駄な再試行より高くつく。冷却の上限を置いて、
// 相手が復帰すれば自然に戻る形にしてある。
//
// 設定を直したとき（LoadChannels）は状態を捨てる。運用者が手を入れたのなら、
// 過去の失敗を根拠に止め続ける理由が無い。
const (
	// openAfterFailures は遮断までの連続失敗回数。
	//
	// 上記の実例では 14 回でブロックされた。もっと早く止まる必要があるが、
	// 1〜2 回で止めると瞬断のたびに通知が欠ける。実測とその手前の間を取る。
	openAfterFailures = 5

	// initialOpenCooldown は最初の遮断の長さ。以後、開き直すたびに倍。
	initialOpenCooldown = 1 * time.Minute

	// maxOpenCooldown は冷却の上限。これ以上は延ばさない——相手が復帰した
	// ときに気づくまでが長くなりすぎる。
	maxOpenCooldown = 30 * time.Minute
)

// channelCircuit はチャンネル 1 本ぶんの遮断器の状態。
type channelCircuit struct {
	consecutiveFailures int
	openUntil           time.Time
	cooldown            time.Duration
}

// channelAvailable は、いまそのチャンネルへ送ってよいかを返す。
//
// open の間は false。冷却が明けた最初の 1 回だけ true を返す（half-open）
// ——そこで通れば recordSuccess が状態を捨て、落ちれば recordFailure が
// 冷却を倍にして開き直す。
func (d *Dispatcher) channelAvailable(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	c := d.circuits[id]
	if c == nil || c.openUntil.IsZero() {
		return true
	}
	return !d.clock().Before(c.openUntil)
}

// recordSuccess は成功を記録し、遮断器を元に戻す。
func (d *Dispatcher) recordSuccess(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.circuits, id)
}

// recordFailure は失敗を数え、閾値に達したらそのチャンネルを遮断する。
//
// 遮断したことは 1 回だけ報告する。送信ごとの警告は既に出ているので、
// ここで欲しいのは「このチャンネルはもう試していない」という別の事実である。
func (d *Dispatcher) recordFailure(id, name string, sendErr error) {
	d.mu.Lock()
	c := d.circuits[id]
	if c == nil {
		c = &channelCircuit{}
		d.circuits[id] = c
	}
	c.consecutiveFailures++

	now := d.clock()
	// 既に open のまま（half-open の試行が落ちた）なら冷却を倍にする。
	reopened := !c.openUntil.IsZero()
	if !reopened && c.consecutiveFailures < openAfterFailures {
		d.mu.Unlock()
		return
	}

	if c.cooldown == 0 {
		c.cooldown = initialOpenCooldown
	} else if reopened {
		c.cooldown *= 2
		if c.cooldown > maxOpenCooldown {
			c.cooldown = maxOpenCooldown
		}
	}
	c.openUntil = now.Add(c.cooldown)
	failures, cooldown := c.consecutiveFailures, c.cooldown
	d.mu.Unlock()

	metrics.BackgroundFailed("notification_channel_open", sendErr,
		"通知チャンネルへの送信を一時的に止めました（連続失敗）",
		"channel", name, "連続失敗", failures, "再開まで", cooldown.String())
	slog.Warn("通知チャンネルを遮断しました。設定を直すまで、このチャンネルへは送信しません",
		"channel", name, "連続失敗", failures, "冷却", cooldown.String(),
		"理由", "再試行を続けると、相手側に送信元をブロックされることがあります")
}

// resetCircuits は遮断器の状態を全部捨てる。設定が変わったときに呼ぶ。
func (d *Dispatcher) resetCircuits() {
	d.circuits = make(map[string]*channelCircuit)
}

// clock は現在時刻。テストから差し替えるためだけに挟んである。
// 呼び出し側は d.mu を保持していること。
func (d *Dispatcher) clock() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}
