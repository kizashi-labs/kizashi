//go:build windows && prevention

package buildvariant

// The Windows kernel-driver build (edr-agent-windows-amd64-prevention.exe):
// pre-execution deny, agent self-protection (tamper) and credential-access
// auditing are compiled in, all driven through the KizashiPrevention driver.
//
// ★ **この版は、ドライバがロードされていなければ既定ビルドと同じ挙動になる。**
// prevention / tamper / cred のどのサービスも `runner.Start()` がドライバの
// 制御デバイスを開けなければログを出して戻るだけで、実行はブロックされない。
// Linux の `ebpf` 版が lsm=bpf のホストでしか防御できないのと同じ関係で、
// Windows ではその条件が「ドライバがロードされていること」にあたる。
//
// 現時点でドライバをロードできるのは testsigning を有効にしたホストだけである
// （本番署名は EV 証明書と Partner Center の Attestation 待ち。
// docs/ops/Windowsドライバ本番署名 調達ランブック.md）。**したがってこの版を
// 配っただけでは防御は有効にならない。** その状態はハートビートで見分けられる:
// `protection.Detect()` が Reason に "KizashiPrevention driver not loaded" を
// 載せて observe を返すので、「防御版を入れたのにドライバが無い」端末は
// 既定ビルドの端末と区別できる（internal/protection/detect_windows_prevention.go）。
//
// それでも別の variant として配るのは、Linux の `ebpf` 版と同じ理由による。
// 自己更新は variant を持って回るので、この名前が無いと**防御版を入れた端末が
// 次の自己更新で既定ビルドへ静かに落ちる**（#681 が塞いだ穴）。
const name = "prevention"
