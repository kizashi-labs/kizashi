package detection

import (
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 検証環境の `rules` テーブルに実際に入っていた本文。同じ選択の中に
// `CommandLine|contains` が 2 回あり、YAML の重複キーになる。
const brokenLogDeletionRule = `title: Log and Evidence File Deletion
id: a1b2c3d4-0021-4000-8000-000000000021
logsource:
  category: process_creation
  product: windows
detection:
  delete_logs:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
    CommandLine|contains:
      - 'del /f /q'
      - 'Remove-Item -Force'
    CommandLine|contains:
      - '.log'
      - '\Logs\'
      - 'Prefetch'
  condition: delete_logs
level: medium
`

// scripts/add_sigma_rules.ps1 に入れ直した形。選択を 2 つに分けて AND で結ぶ。
const fixedLogDeletionRule = `title: Log and Evidence File Deletion
id: a1b2c3d4-0021-4000-8000-000000000021
logsource:
  category: process_creation
  product: windows
detection:
  delete_verb:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
    CommandLine|contains:
      - 'del /f /q'
      - 'Remove-Item -Force'
  log_target:
    CommandLine|contains:
      - '.log'
      - '\Logs\'
      - 'Prefetch'
  condition: delete_verb and log_target
level: medium
`

// 壊れた本文が保存前に弾かれること。
//
// ★ これが無かった間、この本文は enabled=true で保存され、気付ける手掛かりは
// server-api 起動時の WARN 1 行だけだった。**画面上はルールが有効に見える**ので、
// T1070.004 (証跡削除) の検知が丸ごと効いていないことが誰にも見えなかった。
func TestValidateSigmaRuleRejectsDuplicateKey(t *testing.T) {
	err := ValidateSigmaRule(brokenLogDeletionRule)
	if err == nil {
		t.Fatal("重複キーの YAML が検証を通ってしまいました")
	}
	if !strings.Contains(err.Error(), "already defined") {
		t.Errorf("エラーが重複キーを指していません: %v", err)
	}
}

// 直した本文が通ること。
func TestValidateSigmaRuleAcceptsFixedRule(t *testing.T) {
	if err := ValidateSigmaRule(fixedLogDeletionRule); err != nil {
		t.Fatalf("直したルールが検証を通りません: %v", err)
	}
}

// ★ **通るだけでは足りない。実際に発火することまで見る。**
//
// 重複キーを消すだけなら `condition: delete_verb` でも検証は通る。それだと
// 「cmd.exe が何か消した」で鳴り、ログ以外の削除まで拾う別の壊れ方になる。
// 元の意図は「削除コマンド **かつ** 対象がログ」の AND なので、そこを固定する。
func TestFixedLogDeletionRuleActuallyFires(t *testing.T) {
	e := NewSigmaEvaluator()
	if err := e.LoadRule(fixedLogDeletionRule); err != nil {
		t.Fatalf("ロードできません: %v", err)
	}

	cases := []struct {
		name string
		evt  map[string]interface{}
		want bool
	}{
		{
			name: "ログを消している",
			evt: map[string]interface{}{
				"Image":       `C:\Windows\System32\cmd.exe`,
				"CommandLine": `cmd.exe /c del /f /q C:\Windows\System32\LogFiles\access.log`,
			},
			want: true,
		},
		{
			name: "PowerShell で Prefetch を消している",
			evt: map[string]interface{}{
				"Image":       `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				"CommandLine": `Remove-Item -Force C:\Windows\Prefetch\*`,
			},
			want: true,
		},
		{
			// 削除はしているが対象がログではない。AND が効いていないと鳴る。
			name: "一時ファイルを消しているだけ",
			evt: map[string]interface{}{
				"Image":       `C:\Windows\System32\cmd.exe`,
				"CommandLine": `cmd.exe /c del /f /q C:\Temp\build.tmp`,
			},
			want: false,
		},
		{
			// ログに触れているが削除していない。
			name: "ログを読んでいるだけ",
			evt: map[string]interface{}{
				"Image":       `C:\Windows\System32\cmd.exe`,
				"CommandLine": `cmd.exe /c type C:\Windows\Logs\setup.log`,
			},
			want: false,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// 実イベントは必ず種別を持つ（ingestion の promoteEventType）。
			// 入れ忘れると EDR_SIGMA_CATEGORY_GATE=1 の構成でカテゴリゲートが
			// fail-closed に働き、**ルールの中身と関係なく**発火しなくなる。
			// ここで一括して入れるのは、事例を足す人が忘れられないようにするため。
			// このルールは logsource.category: process_creation。
			evt := map[string]interface{}{"type": "process"}
			for k, v := range c.evt {
				evt[k] = v
			}
			got := len(e.EvaluateEvent(evt)) > 0
			if got != c.want {
				t.Errorf("発火 = %v、want %v", got, c.want)
			}
		})
	}
}

// scripts/add_sigma_rules.ps1 が配っている本文が、いま検証を通ること。
//
// このスクリプトは検証EC2の API へ 25 本を POST する一回限りのものだが、
// **壊れた本文が入った経路そのもの**なので、再実行で同じものを撒き直さない
// ことを固定しておく。**読めなければ落とす**（以前は skip していた。台帳 P4-22）。
func TestAddSigmaRulesScriptContainsNoBrokenRule(t *testing.T) {
	body, err := srcscan.ReadCode("../../../scripts/add_sigma_rules.ps1")
	if err != nil {
		t.Fatalf("スクリプトを読めません: %v", err)
	}
	if strings.Contains(body, "condition: delete_logs") {
		t.Error("重複キーのままの delete_logs が残っています")
	}
	if !strings.Contains(body, "condition: delete_verb and log_target") {
		t.Error("直した condition が見つかりません")
	}
}
