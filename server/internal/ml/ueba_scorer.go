package ml

import (
	"math"
	"sync"
	"time"
)

// DefaultUEBAHalfLife は行動リスクの半減期の既定値です。
//
// **この値が「UEBA スコアはいつの振る舞いの話か」を決めます。** 24 時間なら、
// 昨日の 1 件は今日の 0.5 件ぶんの重みで効きます。
//
// 24 時間にしたのは、画面のボードが直近 7 日を見ているためです。半減期 24h なら
// 7 日前の寄与は 2^-7 ≒ 0.8% まで落ち、窓の端で値が跳ねません。逆に半減期を
// 7 日にすると窓から出る瞬間まで半分残り、「窓を外れた途端に下がる」という
// 段差が出ます。
const DefaultUEBAHalfLife = 24 * time.Hour

// UEBAScorer computes risk scores for users/entities based on behavioral features.
//
// **スコアは時間で減衰します。** 以前は累積カウンタで、一度上がった端末は
// 二度と下がりませんでした（アラートが 20 件を超えた時点で下限 20 点が固定され、
// 静かになっても赤いまま）。実測では 3,000 件アラートが出た端末が上限に
// 張り付き、「いま異常か」ではなく「これまでに何件出たか」を表していました。
type UEBAScorer struct {
	mu       sync.RWMutex
	profiles map[string]*UserProfile
	forest   *IsolationForest
	halfLife time.Duration
	// now は時刻の入口。テストが時間を進められるようにここに集約します。
	now func() time.Time
}

// UserProfile holds behavioral statistics for a single user/entity.
//
// 件数系が float なのは減衰後の**実効件数**だからです。「3.7 件」は
// 「4 件出たが 1 件はもう古い」を意味します。整数に丸めると減衰が消えます。
type UserProfile struct {
	EntityID       string
	EntityType     string      // "user" or "agent"
	LoginHours     [24]float64 // hourly login frequency (decayed)
	AvgSessionMins float64
	TypicalSrcIPs  map[string]int
	AlertCount     float64
	FailedLogins   float64
	DataTransferGB float64
	LastUpdated    time.Time
	// RiskScore は LastUpdated 時点の値です。**読むときは必ず
	// riskAtLocked(p, now) を通してください** —— 直接読むと、止まった端末が
	// 最後に付いた値のまま赤く残ります。
	RiskScore float64
	// EventBonus は LastUpdated のイベント単体が持ち込んだ加点（時間外・
	// 新規IP・権限昇格・大量ダウンロード）です。累積ではなく一過性の信号なので、
	// 累積カウンタとは別に持ち、同じ係数で減衰させます。分けずに RiskScore へ
	// 畳み込むと、一度の権限昇格の +25 が永久に残ります。
	EventBonus float64
}

// NewUEBAScorer creates a new UEBA scorer with the default half-life.
func NewUEBAScorer() *UEBAScorer {
	return &UEBAScorer{
		profiles: make(map[string]*UserProfile),
		forest:   NewIsolationForest(100, 256),
		halfLife: DefaultUEBAHalfLife,
		now:      time.Now,
	}
}

// SetHalfLife overrides the decay half-life. 0 以下は無視します（減衰を
// 無効化する経路は用意しません —— それが直前の不具合そのものだからです）。
func (s *UEBAScorer) SetHalfLife(d time.Duration) {
	if d <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.halfLife = d
}

// HalfLife returns the configured decay half-life.
func (s *UEBAScorer) HalfLife() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.halfLife
}

// decayFactor は elapsed 経過後に残る割合 (2^(-elapsed/halfLife)) です。
func (s *UEBAScorer) decayFactor(elapsed time.Duration) float64 {
	if elapsed <= 0 || s.halfLife <= 0 {
		return 1
	}
	return math.Exp2(-elapsed.Seconds() / s.halfLife.Seconds())
}

// decayLocked applies elapsed decay to the accumulating counters in place.
// 呼び出し側が書き込みロックを保持していること。
func (s *UEBAScorer) decayLocked(p *UserProfile, now time.Time) {
	if p.LastUpdated.IsZero() {
		return
	}
	f := s.decayFactor(now.Sub(p.LastUpdated))
	if f >= 1 {
		return
	}
	p.AlertCount *= f
	p.FailedLogins *= f
	p.DataTransferGB *= f
	p.EventBonus *= f
	for i := range p.LoginHours {
		p.LoginHours[i] *= f
	}
	p.LastUpdated = now
}

// UpdateProfile updates the behavioral profile for an entity, as of now.
func (s *UEBAScorer) UpdateProfile(entityID, entityType string, features UserBehaviorFeatures) {
	s.UpdateProfileAt(entityID, entityType, features, s.now())
}

// UpdateProfileAt updates the profile with an explicit event time.
//
// **起動時の作り直しのためにあります。** プロファイルはメモリ上にしかないので
// プロセスが再起動すると消えます。直近のアラートを流し直して復元するとき、
// 「いま」で足すと 3 日ぶんのアラートが全部いまの出来事になり、静かな端末が
// 再起動直後だけ赤くなります。イベントの実時刻で足せば、減衰がそのまま
// 効いて再起動前と同じ値に戻ります。
//
// ts が既存の LastUpdated より古い場合、減衰は進めずに寄与だけ足します
// （時計を巻き戻すと、後から来た古いイベントが新しい分を「未来から減衰」
// させてしまうため）。
func (s *UEBAScorer) UpdateProfileAt(entityID, entityType string, features UserBehaviorFeatures, ts time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := ts
	if now.IsZero() {
		now = s.now()
	}
	profile, exists := s.profiles[entityID]
	if !exists {
		profile = &UserProfile{
			EntityID:      entityID,
			EntityType:    entityType,
			TypicalSrcIPs: make(map[string]int),
		}
		s.profiles[entityID] = profile
	}

	// **新しい寄与を足す前に、既存分を「いま」まで減衰させます。** 順序が逆だと
	// 今回の 1 件まで一緒に古びます。
	s.decayLocked(profile, now)

	if features.LoginHour >= 0 && features.LoginHour < 24 {
		profile.LoginHours[features.LoginHour]++
	}
	if features.SrcIP != "" {
		profile.TypicalSrcIPs[features.SrcIP]++
	}
	profile.AlertCount += float64(features.NewAlerts)
	profile.FailedLogins += float64(features.FailedLogins)
	profile.DataTransferGB += features.DataTransferGB
	profile.EventBonus = eventBonus(features)
	// 時系列を巻き戻さない。decayLocked は elapsed<=0 で何もしないので、
	// ここで戻すと次のイベントが二重に減衰される。
	if now.After(profile.LastUpdated) {
		profile.LastUpdated = now
	}

	// 表示用の控え。読むときは riskAtLocked を通します。
	profile.RiskScore = s.riskAtLocked(profile, profile.LastUpdated)
}

// UserBehaviorFeatures represents features for a single event/session.
type UserBehaviorFeatures struct {
	LoginHour      int
	SrcIP          string
	NewAlerts      int
	FailedLogins   int
	DataTransferGB float64
	IsOffHours     bool
	IsNewLocation  bool
	PrivilegeEscal bool
	MassDownload   bool
}

// GetRiskScore returns the current risk score (0-100) for an entity.
//
// **「いま」の値を返します。** 以前は最後に計算した値をそのまま返していたため、
// 止まった端末が最後のスコアのまま赤く残りました。
func (s *UEBAScorer) GetRiskScore(entityID string) float64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.profiles[entityID]
	if !ok {
		return 0
	}
	return s.riskAtLocked(p, s.now())
}

// GetTopRiskyEntities returns the top N riskiest entities.
//
// 返す UserProfile は「いま」に減衰させた写しです。保持している構造体をそのまま
// 返すと、呼び出し側（管理画面の ML 分析）が古い値を見ます。
func (s *UEBAScorer) GetTopRiskyEntities(n int) []UserProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.now()
	profiles := make([]UserProfile, 0, len(s.profiles))
	for _, p := range s.profiles {
		c := *p
		f := 1.0
		if !p.LastUpdated.IsZero() {
			f = s.decayFactor(now.Sub(p.LastUpdated))
		}
		if f < 1 {
			c.AlertCount *= f
			c.FailedLogins *= f
			c.DataTransferGB *= f
			c.EventBonus *= f
			for i := range c.LoginHours {
				c.LoginHours[i] *= f
			}
		}
		c.RiskScore = s.riskAtLocked(p, now)
		profiles = append(profiles, c)
	}

	// Sort by risk score descending (simple selection)
	for i := 0; i < len(profiles)-1; i++ {
		for j := i + 1; j < len(profiles); j++ {
			if profiles[j].RiskScore > profiles[i].RiskScore {
				profiles[i], profiles[j] = profiles[j], profiles[i]
			}
		}
	}

	if n > len(profiles) {
		n = len(profiles)
	}
	return profiles[:n]
}

// eventBonus は「そのイベント単体」の加点です。累積しません。
func eventBonus(f UserBehaviorFeatures) float64 {
	score := 0.0
	if f.IsOffHours {
		score += 20 // Off-hours activity
	}
	if f.IsNewLocation {
		score += 15 // New/unusual source IP
	}
	if f.PrivilegeEscal {
		score += 25 // Privilege escalation attempt
	}
	if f.MassDownload {
		score += 20 // Mass download
	}
	return score
}

// riskAtLocked は now 時点の 0-100 スコアです。呼び出し側がロックを保持のこと。
//
// 累積側（実効件数）と一過性側（EventBonus）に同じ減衰係数を掛けます。
// LastUpdated 時点では従来と同じ値になり、そこから時間とともに 0 へ向かいます。
func (s *UEBAScorer) riskAtLocked(p *UserProfile, now time.Time) float64 {
	f := 1.0
	if !p.LastUpdated.IsZero() {
		f = s.decayFactor(now.Sub(p.LastUpdated))
	}

	// 減衰後の実効件数で持ち点を出す。
	failed := p.FailedLogins * f
	alerts := p.AlertCount * f
	transfer := p.DataTransferGB * f

	score := p.EventBonus * f

	// Failed logins (+10 per, capped at 30)
	score += math.Min(failed*10, 30)

	// High alert count (+1 per alert, capped at 20)
	score += math.Min(alerts, 20)

	// Large data transfer (>1GB = +10, >10GB = +20)
	if transfer > 10 {
		score += 20
	} else if transfer > 1 {
		score += 10
	}

	// Use Isolation Forest for anomaly component if trained
	if s.forest.IsTrained() {
		decayed := *p
		decayed.AlertCount = alerts
		decayed.FailedLogins = failed
		decayed.DataTransferGB = transfer
		anomalyScore := s.forest.Score(profileToVector(&decayed, UserBehaviorFeatures{}))
		// Map [0.5, 1.0] → [0, 30] additional score
		if anomalyScore > 0.5 {
			score += (anomalyScore - 0.5) * 60
		}
	}

	if score < 0 {
		return 0
	}
	return math.Min(score, 100)
}

// profileToVector converts a user profile to a feature vector for IF.
func profileToVector(p *UserProfile, f UserBehaviorFeatures) []float64 {
	offHours := 0.0
	if f.IsOffHours {
		offHours = 1.0
	}
	newLoc := 0.0
	if f.IsNewLocation {
		newLoc = 1.0
	}
	privEsc := 0.0
	if f.PrivilegeEscal {
		privEsc = 1.0
	}
	mass := 0.0
	if f.MassDownload {
		mass = 1.0
	}
	return []float64{
		float64(f.LoginHour),
		offHours,
		newLoc,
		privEsc,
		mass,
		p.AlertCount,
		p.FailedLogins,
		p.DataTransferGB,
		float64(len(p.TypicalSrcIPs)),
	}
}

// TrainOnProfiles retrains the Isolation Forest on all current profiles.
func (s *UEBAScorer) TrainOnProfiles() {
	s.mu.RLock()
	now := s.now()
	data := make([][]float64, 0, len(s.profiles))
	for _, p := range s.profiles {
		c := *p
		f := 1.0
		if !p.LastUpdated.IsZero() {
			f = s.decayFactor(now.Sub(p.LastUpdated))
		}
		if f < 1 {
			c.AlertCount *= f
			c.FailedLogins *= f
			c.DataTransferGB *= f
		}
		data = append(data, profileToVector(&c, UserBehaviorFeatures{}))
	}
	s.mu.RUnlock()

	if len(data) < 10 {
		return // Not enough data to train
	}
	s.forest.Train(data)
}
