// Package config handles agent configuration loading and hot-reload.
package config

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
)

// Config is the full agent configuration.
type Config struct {
	Agent      AgentConfig      `toml:"agent"`
	Server     ServerConfig     `toml:"server"`
	Collection CollectionConfig `toml:"collection"`
	Logging    LoggingConfig    `toml:"logging"`
	Quarantine QuarantineConfig `toml:"quarantine"`
	FIM        FIMConfig        `toml:"fim"`
}

// FIMConfig controls the File Integrity Monitoring collector.
type FIMConfig struct {
	// Enabled activates the FIM polling collector.
	// Can also be set via the FIM_ENABLED=true environment variable.
	Enabled bool `toml:"enabled"`
	// IntervalSec is the polling interval in seconds (default 60).
	IntervalSec int `toml:"interval_sec"`
}

type AgentConfig struct {
	ID       string `toml:"id"`
	Hostname string `toml:"hostname"`
}

type ServerConfig struct {
	URL               string `toml:"url"`
	CACert            string `toml:"ca_cert"`
	ClientCert        string `toml:"client_cert"`
	ClientKey         string `toml:"client_key"`
	GRPCPort          int    `toml:"grpc_port"`
	IngestionGRPCPort int    `toml:"ingestion_grpc_port"`
	// GRPCAddress は gRPC（イベントの送り先・コマンド・登録）が繋ぐ先を
	// "ホスト:ポート" で明示する。空なら従来どおり url のホストに
	// ingestion_grpc_port を付けた先（transport.IngestionAddr）。
	//
	// ★REST の API（url）と送り先（ingestion 9091）が別の名前で届く構成のための
	// もの。2026-12-21、検証 EC2 の自前の agent で url を API の公開名
	// （https://203-0-113-10.nip.io）へ変えたところ、gRPC まで
	// 203-0-113-10.nip.io:9091 へ向き、繋がらずに 19 分間イベントが途絶えた。
	// 両方を 1 つの url から組んでいる限り、片方だけを動かせなかった。
	//
	// ★**ライブレスポンスの callback_url の照合（response.CheckCallbackOrigin）は
	// これを見ない。** 照合の相手は url のまま。callback は REST で取りに行く先で、
	// gRPC の送り先とは別の問いだから。ここを相手にすると、送り先を書き換えられた
	// 者が callback を自分のサーバへ向けられる。
	GRPCAddress       string `toml:"grpc_address"`
	ConnectTimeoutSec int    `toml:"connect_timeout_sec"`
	// CertPins is a list of SHA-256 SPKI fingerprints (base64-std).
	// If non-empty, the server leaf certificate must match one of these pins.
	// Generate with: openssl x509 -noout -pubkey -in server.crt | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
	CertPins []string `toml:"cert_pins"`
}

type CollectionConfig struct {
	ProcessMonitoring     bool     `toml:"process_monitoring"`
	FileMonitoring        bool     `toml:"file_monitoring"`
	NetworkMonitoring     bool     `toml:"network_monitoring"`
	DNSMonitoring         bool     `toml:"dns_monitoring"`
	RegistryMonitoring    bool     `toml:"registry_monitoring"`
	AuthMonitoring        bool     `toml:"auth_monitoring"`
	YARAScanOnExec        bool     `toml:"yara_scan_on_exec"`
	EventBatchIntervalMS  int      `toml:"event_batch_interval_ms"`
	ConfigPollIntervalSec int      `toml:"config_poll_interval_sec"`
	LocalBufferSizeMB     int      `toml:"local_buffer_size_mb"`
	MonitoredPaths        []string `toml:"monitored_paths"`
	ExcludedPaths         []string `toml:"excluded_paths"`
	MaxEventsPerSecond    int      `toml:"max_events_per_second"`
}

type LoggingConfig struct {
	Level      string `toml:"level"`
	File       string `toml:"file"`
	MaxSizeMB  int    `toml:"max_size_mb"`
	MaxBackups int    `toml:"max_backups"`
}

type QuarantineConfig struct {
	Dir string `toml:"dir"`
}

// Manager handles config loading and hot-reload.
type Manager struct {
	mu       sync.RWMutex
	current  *Config
	filePath string
	version  uint64
	// policy is the assigned policy in force, re-applied after every Load so a
	// reload does not revert to the file's values. nil means none was applied.
	policy *PolicyModules
}

func NewManager(filePath string) *Manager {
	return &Manager{filePath: filePath}
}

// Load reads and parses the config file.
func (m *Manager) Load() error {
	cfg := defaultConfig()

	data, err := os.ReadFile(m.filePath)
	if err != nil {
		return fmt.Errorf("read config file: %w", err)
	}

	// **`toml.Unmarshal` ではなく `toml.Decode` です。** 返る MetaData だけが
	// 「キーが書かれていない」と「空文字が書かれている」を区別できます。
	// 既定値を埋める判断はその区別の上にしか置けません（下の applyLogFileDefault）。
	md, err := toml.Decode(string(data), cfg)
	if err != nil {
		return fmt.Errorf("parse config: %w", err)
	}

	applyLogFileDefault(cfg, md, m.filePath)
	applyQuarantineDirDefault(cfg, m.filePath)

	if fixed, changed := normalizeServerURL(cfg.Server.URL, cfg.Server.CACert); changed {
		slog.Warn("server.url に scheme がありません。補って使います（設定ファイルも直してください）",
			"configured", cfg.Server.URL, "using", fixed, "file", m.filePath)
		cfg.Server.URL = fixed
	}

	if err := validate(cfg); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}

	m.mu.Lock()
	m.current = cfg
	m.version++
	// ★★Re-apply the server's policy on top of the file we just read.
	//
	// Load() replaces m.current wholesale, so without this every reload threw
	// the assigned policy away and went back to the file's values. That is not
	// only the restart path: Load() is called from four places — start-up,
	// after enrolment writes a new id or certificate, on the server's own
	// CmdReloadConfig command, and from WatchFile when the config file's mtime
	// changes. So the SERVER could discard the policy it had just pushed, by
	// sending reload_config.
	//
	// It is re-applied here rather than at the four call sites, because a rule
	// that every caller must remember is a rule that one caller will not.
	m.applyPolicyLocked()
	m.mu.Unlock()

	return nil
}

// Get returns the current config (safe for concurrent use).
func (m *Manager) Get() *Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current
}

// Version returns the current config version (increments on each reload).
func (m *Manager) Version() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.version
}

// PolicyModules is what an assigned policy can actually change in this config.
//
// ★★What a policy says about collection is carried by Managed/Enabled, not by
// the two bool fields. The server's buildEnabledModules emits five names —
// {"network","dns","process","file","registry"} — since P5-43's migration
// (#2143); `auth` is still never named, so the endpoint keeps whatever the file
// says for it. Network and DNS stay as their own fields only so that an
// endpoint rolled BACK to a version that does not know Managed/Enabled can
// still read the saved copy. The ceiling rides along because the same command
// carries mem_limit_mb and the same saved copy has to restore it.
//
// ★This comment said "deliberately only the two toggles" until 2026-12-01,
// three days after the five names shipped. It was found while verifying
// orders 33/34 on a live endpoint, whose log printed the five:
// `面倒を見る=[network dns process file registry]` (section 39).
//
// The previous shape (RemoteConfig) listed every collection field, and the
// caller filled the ones the server does not send from the config it had just
// read. That worked while it was applied once, in memory. ★It could not be
// remembered: re-applying it after a later reload would write the OLD file's
// process/file monitoring and path lists back over the NEW file's — turning a
// sensor off from a file nobody edited. Narrowing the type to what the server
// actually sends makes that impossible instead of guarding against it.
type PolicyModules struct {
	PolicyID string `json:"policy_id"`
	Network  bool   `json:"network"`
	DNS      bool   `json:"dns"`
	// MemLimitMB is 0 when the server did not send one (an older server, or a
	// policy saved before this field existed). 0 means "leave the ceiling
	// alone", never "no ceiling".
	MemLimitMB int `json:"mem_limit_mb,omitempty"`
	// ★**Managed は「サーバが面倒を見ると言った切り替えの名前」、Enabled は
	// そのうち入っているもの。** 2026-11-30 から（台帳 P5-43 の移植）。
	//
	// Network / DNS の 2 欄だけでは、切り替えが増えるたびに欄を足すことになり、
	// **古い控えを読んだときに「無い欄」を false と読んでセンサーを止める**。
	// 名前で持てば、知らない名前は触らずに済む。
	//
	// ★**古い控え（順 34〜）には無い。** 空のときは Network / DNS を
	// {"network","dns"} の指示として読む（Toggles がそうする）。だから
	// 既存の端末は、更新した瞬間も挙動が変わらない。
	Managed []string `json:"managed,omitempty"`
	Enabled []string `json:"enabled,omitempty"`
}

// Toggles は「この指示が書き換える収集の切り替え」を name -> on で返す。
//
// ★ ここに**出てこない名前は触らない**。サーバが知らない切り替えを
// 「切れ」と読むと、古いサーバが新しい端末のセンサーを黙って止める。
func (p PolicyModules) Toggles() map[string]bool {
	if len(p.Managed) == 0 {
		// 古い控え、または Managed を送らない古いサーバ。
		return map[string]bool{"network": p.Network, "dns": p.DNS}
	}
	on := make(map[string]bool, len(p.Enabled))
	for _, e := range p.Enabled {
		on[e] = true
	}
	out := make(map[string]bool, len(p.Managed))
	for _, m := range p.Managed {
		out[m] = on[m]
	}
	return out
}

// ApplyPolicyModules applies an assigned policy and remembers it, so that the
// next Load() does not throw it away.
func (m *Manager) ApplyPolicyModules(p PolicyModules) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policy = &p
	m.applyPolicyLocked()
}

// PolicyModules returns the policy in force, if one was applied.
func (m *Manager) PolicyModules() (PolicyModules, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.policy == nil {
		return PolicyModules{}, false
	}
	return *m.policy, true
}

// applyPolicyLocked writes the remembered policy over m.current. The caller
// holds m.mu.
//
// ★Only the two toggles are touched. Everything else in the config keeps the
// value the file gave it, which is why this can be re-run after every reload.
func (m *Manager) applyPolicyLocked() {
	if m.policy == nil || m.current == nil {
		return
	}
	c := *m.current // shallow copy
	// ★**面倒を見ると言われた切り替えだけを書き換える。** 一覧に無い名前は
	// 触らない（PolicyModules.Toggles が理由を書いている）。
	for name, on := range m.policy.Toggles() {
		switch name {
		case "network":
			c.Collection.NetworkMonitoring = on
		case "dns":
			c.Collection.DNSMonitoring = on
		case "process":
			c.Collection.ProcessMonitoring = on
		case "file":
			c.Collection.FileMonitoring = on
		case "registry":
			c.Collection.RegistryMonitoring = on
		}
	}
	m.current = &c
	m.version++
}

// WatchFile polls the config file for changes and reloads when modified.
func (m *Manager) WatchFile(interval time.Duration, onChange func()) {
	var lastMod time.Time

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for range ticker.C {
		info, err := os.Stat(m.filePath)
		if err != nil {
			continue
		}
		if info.ModTime().After(lastMod) {
			lastMod = info.ModTime()
			if err := m.Load(); err == nil && onChange != nil {
				onChange()
			}
		}
	}
}

// applyLogFileDefault fills logging.file when the config file does not mention it.
//
// **`defaultConfig()` では埋められません。** 既定の置き場所は設定ファイルの
// 位置から導くので（config.DefaultLogFile）、configPath を知らない
// `defaultConfig()` には決められません。埋めるのはここ 1 箇所です。
//
// # 明示的な `file = ""` は尊重します
//
// 「書いていない」を既定値で埋めるのは書き損じの救済ですが、**意図して
// 無効にした端末の挙動まで変えてはいけません。** TOML にキーが在るかどうかは
// MetaData でしか分からないので、その区別をここで使います:
//
//	（キー無し）      → DefaultLogFile を使う（Windows は {dataDir}\logs\agent.log、
//	                    それ以外は /var/log/edr/agent.log）
//	file = ""        → ファイルには書かない（運用者の明示的な選択）
//	file = "/path"   → そのまま
//
// 後者 2 つの見分けは呼び出し側にも要ります。Load 後に `Logging.File == ""`
// なら**それは明示的に切られている**ということで、`cmd/agent/main.go` は
// そのことを警告として名乗ります（黙って書かないのが 2026-09-24 の症状です）。
func applyLogFileDefault(c *Config, md toml.MetaData, configPath string) {
	if md.IsDefined("logging", "file") {
		return
	}
	c.Logging.File = DefaultLogFile(configPath)
}

// applyQuarantineDirDefault fills quarantine.dir when it would otherwise be empty.
//
// **空文字はファイルシステム直下を意味してしまいます。** `cmd/agent/main.go` は
// `cfg.Quarantine.Dir + "/buffer"` と素朴に連結するので、空なら `/buffer` です。
// 隔離側も同じ値を受け取ります。
//
// # `applyLogFileDefault` と違い、明示的な空文字も埋めます
//
// ログの既定は「キーが無い」ときだけ埋め、`file = ""` は**意図して無効にした**
// 運用者の選択として尊重します。ここは尊重しません —— `dir = ""` に
// 「隔離を無効にする」という意味は無く、**ルート直下に書くという意味になる**
// だけだからです。無効にしたい運用者が選ぶ書き方ではありません。
//
// そのため md は取りません。キーの有無で分ける必要が無く、取ると
// 「見分けているつもりで見分けていない」形になります。
func applyQuarantineDirDefault(c *Config, configPath string) {
	if c.Quarantine.Dir != "" {
		return
	}
	c.Quarantine.Dir = DefaultQuarantineDir(configPath)
}

// normalizeServerURL gives server.url a scheme when it has none.
//
// **scheme の無い server.url では、HTTP を使う経路が全部落ちる。** gRPC は
// transport.extractHost でホスト部だけを取り出すので繋がり、エージェントは
// オンラインに見える。一方で HTTP の経路（プロセスルール取得・ソフトウェア一覧・
// YARA ルール・自己更新・フォレンジック送信…）は cfg.Server.URL をそのまま
// 前置するので、Go の net/http が `unsupported protocol scheme ""` で全部拒否する。
// 2026-09-26 に検証機（ip-10-0-0-11、server.url = "10.0.4.192"）で実測した。
//
// 補い方は runEnrollment と同じ規則にそろえる: CA 証明書があれば https、
// 無ければ http（登録時、http:// のときだけ mTLS を外している）。
// 起動を止めない —— 止めると、HTTP だけ壊れていた端末が丸ごと黙る。
func normalizeServerURL(raw, caCert string) (string, bool) {
	u := strings.TrimSpace(raw)
	if u == "" || strings.Contains(u, "://") {
		return raw, false
	}
	scheme := "http://"
	if strings.TrimSpace(caCert) != "" {
		scheme = "https://"
	}
	return scheme + strings.TrimRight(u, "/"), true
}

func validate(c *Config) error {
	if c.Agent.ID == "" {
		return fmt.Errorf("agent.id は必須です")
	}
	if c.Server.URL == "" {
		return fmt.Errorf("server.url は必須です")
	}
	if err := validateGRPCAddress(c.Server.GRPCAddress); err != nil {
		return err
	}
	return nil
}

// validateGRPCAddress は server.grpc_address が "ホスト:ポート" であることを確かめる。
// 空は「未設定」で通す（url から組む従来の動き）。
//
// scheme 付き（"https://host:9091"）は断る。gRPC の dial は scheme を
// 名前解決の指定（"dns:" など）として読むので、url と同じ書き方をすると
// 黙って別の先へ向く。断れば、書いた人が起動時のエラーで気づく。
func validateGRPCAddress(raw string) error {
	a := strings.TrimSpace(raw)
	if a == "" {
		return nil
	}
	if strings.Contains(a, "://") || strings.Contains(a, "/") {
		return fmt.Errorf("server.grpc_address は \"ホスト:ポート\" で書いてください（scheme やパスは付けない）: %q", raw)
	}
	host, port, err := net.SplitHostPort(a)
	if err != nil {
		return fmt.Errorf("server.grpc_address は \"ホスト:ポート\" で書いてください: %q: %w", raw, err)
	}
	if host == "" {
		return fmt.Errorf("server.grpc_address にホストがありません: %q", raw)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("server.grpc_address のポートが 1〜65535 の数ではありません: %q", raw)
	}
	return nil
}

func defaultConfig() *Config {
	return &Config{
		Collection: CollectionConfig{
			ProcessMonitoring:     true,
			FileMonitoring:        true,
			NetworkMonitoring:     true,
			DNSMonitoring:         true,
			RegistryMonitoring:    true,
			AuthMonitoring:        true,
			YARAScanOnExec:        true,
			EventBatchIntervalMS:  500,
			ConfigPollIntervalSec: 300,
			LocalBufferSizeMB:     100,
			MaxEventsPerSecond:    1000,
		},
		// **FIM にだけ既定値がありませんでした。**
		//
		// `deploy/install/install.sh` は `[fim] enabled = true` を書きますが、
		// `cmd/agent/writeconfig.go` の雛形は `[fim]` 節そのものを持ちません。
		// FIM_ENABLED を設定する配布物も 0 件です。つまり **MSI・.deb/.rpm・
		// macOS pkg で入れた端末では、ファイル完全性監視が動いていませんでした**
		// （実測 2026-10-07）。Response には既定値があるので、同じ欠落でも
		// 自動対処は効いています —— FIM だけが落ちていました。
		//
		// 値は install.sh に合わせます。IntervalSec が 0 でも
		// collector.NewFIMCollector が 60 秒に直しますが、**直す側に頼ると
		// 設定を読んだ人には周期が分かりません。**
		FIM: FIMConfig{
			Enabled:     true,
			IntervalSec: 60,
		},
		Logging: LoggingConfig{
			Level:      "info",
			MaxSizeMB:  50,
			MaxBackups: 3,
		},
		Server: ServerConfig{
			GRPCPort:          9090,
			IngestionGRPCPort: 9091,
			ConnectTimeoutSec: 30,
		},
	}
}
