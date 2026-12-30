// Package machineid reads the endpoint's stable machine fingerprint.
//
// **何のために在るか。** 再インストールすると agent の設定と証明書が消えるので、
// 端末は自分の旧 ID を名乗れず、サーバは新しい UUID を振る。同じ物理ホストが
// 複数行に割れ、退役扱いになった行のアラートは**どの画面からも見えなくなる**
// （実測 2026-11-23、検証 EC2: 1 台の Windows 機が 3 行。各行は前の行が応答を
// 絶った **18〜35 秒後**に登録されていた）。台帳は P4-36。
//
// ★**この指紋は世代を繋ぐためのもので、ID を統合するためのものではない。**
// 「旧 ID をそのまま引き継ぐ」案は退けた —— 検討の経緯は P4-36 に書いてある
// （要点: クローンした AMI では machine id が一致する。その誤りを防ぐ条件
// 「古い行が応答を絶っていること」は、実測した再登録の形（18〜35 秒後。
// プラットフォームの `online` の定義は「last_seen が 5 分以内」）では
// **直したい場面でちょうど効かない**）。
//
// ★**生の識別子は送らない。** SHA-256 の 16 進にしてから送る。照合に要るのは
// 「同じかどうか」だけで、MachineGuid そのものは要らない。DB が漏れても
// OS の識別子は出ない。
package machineid

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Fingerprint returns the hashed machine id, or "" when this host has none.
//
// ★**誤りは呼び手に返すが、登録を止める理由にはしない。** 指紋が取れない端末は
// これまでどおり毎回新しい ID で登録されるだけで、動作は何も悪くならない。
func Fingerprint() (string, error) {
	raw, err := readMachineID()
	if err != nil {
		return "", err
	}
	fp := hashRaw(raw)
	if fp == "" {
		// ★**「読めた」と「指紋が取れた」は別である。**
		//
		// 実測 (2026-11-24、自前 CI ランナーの Docker コンテナ):
		// `/etc/machine-id` は**存在するが中身が空**だった。以前はここで
		// `("", nil)` を返していたので、**呼び手から「読めた」と区別できなかった**
		// （`0 件は答えではない` と同じ形。空の指紋を全台で共有する手前だった）。
		return "", fmt.Errorf("machine id が空です（ファイルは読めたが中身が空。コンテナでは珍しくない）")
	}
	return fp, nil
}

// hashRaw normalises then hashes. Returns "" for an empty or blank reading so
// that **a host with no machine id never shares a fingerprint with another** —
// `sha256("")` is a perfectly good hash of nothing, and every such endpoint
// would collide on it.
func hashRaw(raw string) string {
	// Windows のレジストリは中括弧付き、Linux は改行付きで返す。大文字小文字も
	// 揺れるので、照合の前に揃える。
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.Trim(s, "{}")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
