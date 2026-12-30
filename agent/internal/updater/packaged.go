package updater

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"
)

// パッケージ管理下の端末（deb / rpm で入れたもの）は自己更新しない（台帳 P1-13）。
//
// ## なぜ
//
// deb / rpm のサービス（agent/deploy/linux/edr-watchdog.service）は
// `User=edr`・`ProtectSystem=strict` で動く。ウォッチドッグは本体を
// `/usr/local/bin` で入れ替えるが、そこはサービスの名前空間で読み取り専用で、
// そもそも `root:root 0755` なので edr では書けない。2026-12-07 に systemd を
// PID 1 にしたコンテナで測ると、入れ替えは毎回
//
//	rename /usr/local/bin/edr-agent /usr/local/bin/edr-agent.bak: read-only file system
//
// で落ち、端末は旧版のまま動き続けた（ウォッチドッグの WARN にしか出ない）。
// パッケージで入れた端末の更新は、パッケージ管理（apt / yum と署名済み
// リポジトリ）の仕事にする。updater は更新を据えず、理由をサーバへ出す。
//
// ## 見分け方
//
// パッケージが PackageManagedMarker を中身として持つ（packaging/nfpm/agent.yaml）。
// パッケージを消せばパッケージ管理が一緒に消すので、印だけが残ることは無い。
// install.sh などスクリプトで入れた端末には無いので、従来どおり自己更新する。

// PackageManagedMarker はパッケージが置く印。中身はパッケージの種類（任意）。
var PackageManagedMarker = "/usr/local/share/edr/package-managed"

// PackageManagedPrefix はサーバ側で「パッケージ管理下」を据え付けの失敗と
// 見分けるための固定の書き出し。サーバの store.PackageManagedPrefix と揃えること。
const PackageManagedPrefix = "パッケージ管理下の端末です"

// PackageManaged は、この端末がパッケージ管理下かを返す。2 つ目はパッケージが
// 印に書いた種類（空のこともある）。
func PackageManaged() (bool, string) {
	b, err := os.ReadFile(PackageManagedMarker) // #nosec G304 -- 固定のパス
	if err != nil {
		// 無いのが普通（スクリプトで入れた端末）。それ以外は黙らない。
		if !os.IsNotExist(err) {
			slog.Warn("[updater] パッケージ管理の印を読めません。パッケージ管理下ではないとして扱います",
				"path", PackageManagedMarker, "error", err)
		}
		return false, ""
	}
	return true, strings.TrimSpace(string(b))
}

// PackageManagedMessage はサーバとログに出す文言を組み立てる。
func PackageManagedMessage(kind, heldVersion string) string {
	msg := PackageManagedPrefix + "。自動更新は行わず、パッケージ管理（apt / yum）で更新します"
	if heldVersion != "" {
		msg += fmt.Sprintf("（版 %s はパッケージで入れてください）", heldVersion)
	}
	if kind != "" {
		msg += ": " + kind
	}
	return msg
}

// ReportPackageManaged は「パッケージ管理下なので自己更新しない」をサーバへ出す。
// 口は監督者なしの報告と同じ（watchdog-status）。サーバは書き出しで見分ける。
func (u *Updater) ReportPackageManaged(ctx context.Context, kind, heldVersion string) error {
	return u.postWatchdogReport(ctx, WatchdogReport{
		Error:   PackageManagedMessage(kind, heldVersion),
		ErrorAt: time.Now().UTC().Format(time.RFC3339),
	})
}
