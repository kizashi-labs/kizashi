package updater

// 版の比較はこのファイルに置く。poller.go（サーバ自身の更新を GitHub から
// 探す側）と release.go（エージェントの配布マニフェスト）の両方が使う。
//
// **公開版（Kizashi）は、このファイルと release.go・provenance.go だけを同梱する**
// （scripts/public-snapshot/EXCLUDE.txt の `!` 行）。エージェントの配布
// （internal/agentdist・download_handler）が配布マニフェストを読むためで、
// サーバ自身の更新（poller / applier）は有償版に残す。ここに poller 側の
// 型や関数を持ち込むと、公開版の server がビルドできなくなる。

import (
	"fmt"
	"strconv"
	"strings"
)

// ─── Version comparison (semver-lite) ────────────────────────────────────

// IsNewerVersion reports whether candidate > current (both semver-style
// "vX.Y.Z" or "X.Y.Z"). Pre-release tags after a "-" are ignored for the
// comparison since channel filtering already gates them.
func IsNewerVersion(current, candidate string) (bool, error) {
	cur, err := parseSemver(current)
	if err != nil {
		return false, fmt.Errorf("parse current %q: %w", current, err)
	}
	cand, err := parseSemver(candidate)
	if err != nil {
		return false, fmt.Errorf("parse candidate %q: %w", candidate, err)
	}
	for i := 0; i < 3; i++ {
		if cand[i] > cur[i] {
			return true, nil
		}
		if cand[i] < cur[i] {
			return false, nil
		}
	}
	return false, nil
}

func parseSemver(v string) ([3]int, error) {
	out := [3]int{}
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, fmt.Errorf("expected 3 components, got %d in %q", len(parts), v)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, fmt.Errorf("component %d (%q): %w", i, p, err)
		}
		if n < 0 {
			return out, fmt.Errorf("component %d is negative", i)
		}
		out[i] = n
	}
	return out, nil
}

// stripVPrefix normalises "v1.0.1" → "1.0.1" before storing in DB.
// We standardise on no-prefix to match the docker/metadata-action output.
func stripVPrefix(s string) string {
	return strings.TrimPrefix(strings.TrimSpace(s), "v")
}
