package detection

import "testing"

// SigmaHQ の「Potential Mpclient.DLL Sideloading」（id 418dc89a-…、image_load）。
// 検証 EC2 の rules 表（source=sigmahq）にある本文から detection 部を写したもの
// （作者 Bhabesh Raj、SigmaHQ / DRL 1.1）。リポジトリの rulepacks には無い。
const mpclientSideloadRule = `title: Potential Mpclient.DLL Sideloading
id: 418dc89a-9808-4b87-b1d7-e5ae0cb6effc
status: test
author: Bhabesh Raj
logsource:
    product: windows
    category: image_load
detection:
    selection:
        ImageLoaded|endswith: '\mpclient.dll'
        Image|endswith:
            - '\MpCmdRun.exe'
            - '\NisSrv.exe'
    filter_main_known_locations:
        Image|startswith:
            - 'C:\Program Files (x86)\Windows Defender\'
            - 'C:\Program Files\Microsoft Security Client\'
            - 'C:\Program Files\Windows Defender\'
            - 'C:\ProgramData\Microsoft\Windows Defender\Platform\'
            - 'C:\Windows\WinSxS\'
    condition: selection and not 1 of filter_main_*
level: high
`

// 2026-11-23 22:21Z に ENDPOINT-02 から届いた image_load（アラート c188fe3f-… の raw_event）
// の、ingestion が書く raw_data の形。正規の Defender が自分のフォルダの MpClient.dll を
// 読んでいる。process_image_path は 1.4.52 からの agent が載せる欄で、ここでは
// MpCmdRun.exe の正規の場所（読み込まれた DLL と同じ Platform の版フォルダ）を置く。
func mpcmdrunImageLoad(processImagePath, imageLoaded string) map[string]interface{} {
	inner := map[string]interface{}{
		"image_loaded":     imageLoaded,
		"process_name":     "MpCmdRun.exe",
		"pid":              float64(5440),
		"signed":           true,
		"signature_status": "valid",
		"signer":           "",
	}
	if processImagePath != "" {
		inner["process_image_path"] = processImagePath
	}
	return map[string]interface{}{
		"agent_id": "59c22d1f-7fde-4386-a510-ba80438e41a2",
		"hostname": "WIN-ENDPOINT-02",
		"platform": "windows",
		"type":     "image_load",
		"data":     inner,
	}
}

const (
	realMpClientDLL   = `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpClient.dll`
	realMpCmdRun      = `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpCmdRun.exe`
	sideloadDir       = `C:\Users\Public\Downloads\`
	sideloadMpCmdRun  = sideloadDir + `MpCmdRun.exe`
	sideloadMpClient  = sideloadDir + `mpclient.dll`
	mpclientRuleTitle = "Potential Mpclient.DLL Sideloading"
)

func mpclientFires(t *testing.T, envelope map[string]interface{}) bool {
	t.Helper()
	ev := NewSigmaEvaluator()
	if err := ev.LoadRule(mpclientSideloadRule); err != nil {
		t.Fatalf("LoadRule: %v", err)
	}
	// 製品と同じ入口（AlertPipeline.handleEvent が使う平坦化＋別名）を通す。
	for _, m := range ev.EvaluateEvent(flattenNormalizedEvent(envelope)) {
		if m.RuleTitle == mpclientRuleTitle {
			return true
		}
	}
	return false
}

// ★修正の本体。読み込んだ側の実体が届けば、正規の Defender は除外に当たって鳴らない。
// process_image_path → Image の別名を外すと、この試験が落ちる（除外が空振りして鳴る）。
func TestMpclientSideloadingQuietForGenuineDefender(t *testing.T) {
	if mpclientFires(t, mpcmdrunImageLoad(realMpCmdRun, realMpClientDLL)) {
		t.Fatal("正規の Defender（Platform フォルダの MpCmdRun.exe が同じフォルダの MpClient.dll を" +
			"読む）で鳴った。読み込んだ側の実体（process_image_path）が Image に入っていない")
	}
}

// 本物の横読み込み（Defender の外に置いた MpCmdRun.exe が隣の mpclient.dll を読む。
// LockBit の手口）は鳴り続けること。
func TestMpclientSideloadingStillFiresOutsideDefender(t *testing.T) {
	if !mpclientFires(t, mpcmdrunImageLoad(sideloadMpCmdRun, sideloadMpClient)) {
		t.Fatal("Defender の外の MpCmdRun.exe が mpclient.dll を読んだのに鳴らない")
	}
	// 読み込んだ側が正規の場所でも、読み込まれた DLL の名前が条件。正規の場所の
	// MpCmdRun が別の場所の mpclient.dll を読む形は、このルールの対象外（除外に当たる）。
	// 鳴らないことを固定しておく（ルールの意味がそうなので、変わったら気づけるように）。
	if mpclientFires(t, mpcmdrunImageLoad(realMpCmdRun, sideloadMpClient)) {
		t.Error("正規の場所の MpCmdRun で鳴った（ルールは読み込んだ側の場所で除外する）")
	}
}

// 1.4.51 以前の agent（process_image_path を送らない）では、従来どおり process_name から
// Image を組み立てる。**サーバを先に入れても、古い agent で挙動が変わらないこと。**
// （組み立てた `\MpCmdRun.exe` では除外が当たらないので、これまでどおり鳴る。）
func TestMpclientSideloadingOldAgentUnchanged(t *testing.T) {
	env := mpcmdrunImageLoad("", realMpClientDLL)
	flat := flattenNormalizedEvent(env)
	if got := flat["Image"]; got != `\MpCmdRun.exe` {
		t.Fatalf("古い agent の Image = %v、want `\\MpCmdRun.exe`（process_name からの組み立て）", got)
	}
	if !mpclientFires(t, env) {
		t.Fatal("古い agent の形で挙動が変わった（従来は鳴っていた）")
	}
}
