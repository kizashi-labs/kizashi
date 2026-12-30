//go:build linux

package collector

import "testing"

// コンテナの中のプロセスが写しているライブラリは、コンテナの中のパスで引く。
//
// 実測 (2026-12-10・12-16、検証 EC2 = Ubuntu 22.04): scripts/release/forced-builder.Dockerfile
// （ubuntu:24.04）の docker build で `apt-get install` が libzstd1 を更新し、動いている
// apt-get が /usr/lib/x86_64-linux-gnu/libzstd.so.1.5.5 (deleted) を r-xp で写したまま
// 残った（684,032 バイト。ubuntu:24.04 の libzstd.so.1.5.5 のコード部分と同じ大きさ）。
// ホストには libzstd.so.1.4.8 しか無いので、ホストで引くと「消えたまま」になり、
// 「[MEMORY] 不審な実行メモリ領域: apt-get」が重大度 7 で 2 回鳴った。
func TestDeletedMappingIsLookedUpInsideTheProcessRoot(t *testing.T) {
	const (
		ctr  = "/proc/2683545/root"
		zstd = "/usr/lib/x86_64-linux-gnu/libzstd.so.1.5.5"
		evil = "/usr/lib/x86_64-linux-gnu/libevil.so"
	)
	present := map[string]uint64{
		// コンテナの中: 更新で置き直された（別の inode）
		ctr + zstd: 6226227,
		// ホスト: 同じ名前の別のファイルがある（コンテナの中には無い）
		evil: 4800,
	}
	orig := statInode
	statInode = func(path string) (uint64, bool) {
		ino, ok := present[path]
		return ino, ok
	}
	defer func() { statInode = orig }()

	cases := []struct {
		name     string
		root     string
		perms    string
		pathname string
		inode    string
		want     bool
	}{
		{"コンテナ内のパッケージ更新は数えない", ctr, "r-xp", zstd + " (deleted)", "6226001", false},
		{"前提: ホストで引くと消えたままに見える（直す前の判定）", "", "r-xp", zstd + " (deleted)", "6226001", true},
		{"コンテナ内で消えたものは、ホストに同じパスがあっても怪しい", ctr, "r-xp", evil + " (deleted)", "77", true},
		{"コンテナ内の /tmp は管理外", ctr, "r-xp", "/tmp/dropper (deleted)", "78", true},
		{"更新されたライブラリでも RWX は怪しい", ctr, "rwxp", zstd + " (deleted)", "6226001", true},
		{"memfd はどこでも引けない", ctr, "r-xp", "/memfd:x (deleted)", "79", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, _, _ := isSuspiciousExecRegion(tc.root, tc.perms, tc.pathname, tc.inode); got != tc.want {
				t.Fatalf("isSuspiciousExecRegion(%q, %q, %q) = %v, want %v", tc.root, tc.perms, tc.pathname, got, tc.want)
			}
		})
	}
}

func TestProcRootIsTheProcessRootLink(t *testing.T) {
	if got := procRoot(2683545); got != "/proc/2683545/root" {
		t.Fatalf("procRoot = %q", got)
	}
}
