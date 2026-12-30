package rulebundle

import (
	"encoding/json"
	"fmt"

	"github.com/edr-platform/agent/internal/vendorsig"
)

// Verify checks the detached signature and returns the parsed bundle.
//
// **検証に通らなかったものは、ディスクにもスキャナにも渡しません。**
//
// expectVersion が空でなければ、中身の版がそれと一致することまで見ます。
// 署名が通るだけでは、過去の正しく署名されたバンドルを投げ返す再生を
// 防げません（docs/design/ルール配布設計.md 3-2）。
func Verify(raw []byte, signatureB64, expectVersion string) (*Bundle, error) {
	pub, err := ParsePublicKey()
	if err != nil {
		return nil, err
	}
	// 暗号処理は更新物の検証と同じものを使う。**鍵だけが違う。**
	if err := vendorsig.VerifyWith(pub, raw, signatureB64); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadSignature, err)
	}

	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("rulebundle: バンドルを読めません: %w", err)
	}
	if b.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("rulebundle: 知らない schema_version %d（こちらは %d）",
			b.SchemaVersion, SchemaVersion)
	}

	// **中身から版を計算し直す。** 署名された JSON の version 欄をそのまま
	// 信じると、中身と版が食い違うバンドルを作れてしまう。
	computed, err := ComputeVersion(b.YARA)
	if err != nil {
		return nil, err
	}
	if computed != b.Version {
		return nil, fmt.Errorf("%w: 中身から計算した版 %s、名乗っている版 %s",
			ErrVersionMismatch, computed, b.Version)
	}
	if expectVersion != "" && b.Version != expectVersion {
		return nil, fmt.Errorf("%w: 告げられた版 %s、受け取った版 %s",
			ErrVersionMismatch, expectVersion, b.Version)
	}
	return &b, nil
}
