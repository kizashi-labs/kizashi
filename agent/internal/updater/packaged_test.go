package updater

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackageManaged_ReadsTheMarker(t *testing.T) {
	old := PackageManagedMarker
	defer func() { PackageManagedMarker = old }()

	PackageManagedMarker = filepath.Join(t.TempDir(), "package-managed")
	if ok, _ := PackageManaged(); ok {
		t.Fatal("印が無いのにパッケージ管理下と判定した（スクリプトで入れた端末の自己更新が止まる）")
	}
	if err := os.WriteFile(PackageManagedMarker, []byte("rpm\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, kind := PackageManaged(); !ok || kind != "rpm" {
		t.Fatalf("印を読めていない: %v %q", ok, kind)
	}
}

// サーバ（store.PackageManagedPrefix）はこの書き出しで「据え付けの失敗」と見分ける。
func TestPackageManagedMessage_StartsWithThePrefix(t *testing.T) {
	m := PackageManagedMessage("deb", "1.4.60")
	if !strings.HasPrefix(m, PackageManagedPrefix) || !strings.Contains(m, "1.4.60") {
		t.Errorf("文言: %q", m)
	}
	if strings.HasPrefix(m, UnsupervisedPrefix) {
		t.Error("監督者なしと同じ書き出しにしない")
	}
}
