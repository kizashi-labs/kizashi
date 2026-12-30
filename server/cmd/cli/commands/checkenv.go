package commands

import (
	"fmt"
	"os"

	"github.com/edr-platform/server/internal/envcheck"
	"github.com/spf13/cobra"
)

// newCheckEnvCmd — `.env` が docker compose に渡る前に変形しないかを見る。
//
// **api 側では検出できません。** コンテナに届くのは展開後の値だけで、それが
// 運用者の書いた値と同じかを知る手がかりがありません。だからこの検査は
// サーバではなく運用者の手元で、compose に渡す**前**に回すものです。
//
// CI でも回せません（`.env` はリポジトリに無い）。**動かした人にしか効かない
// 検査です。**「入れたから安全になった」とは読めません。
func newCheckEnvCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "check-env [path]",
		Short: ".env の値が docker compose で変形しないか検査する",
		Long: `.env の値が docker compose に渡る途中で変形しないかを検査します。

docker compose は .env の値に含まれる ` + "`$名前`" + ` を変数参照として展開します。
未定義なら空文字に置き換わるので、**値が黙って別のものになります。**

実際に起きた例 (2026-09-05, 検証環境):

    ADMIN_PASSWORD に $ を含む 12 文字を書いた
    → コンテナには 7 文字が届いた
    → api はその 7 文字を保存し、ログもハッシュも「成功」だった
    → ログインだけが 401 で、外形は「パスワードが違う」としか見えなかった

秘密系のキー (PASSWORD / SECRET / TOKEN / KEY を含む名前) は error、
それ以外は warn として報告します。error が 1 件でもあれば終了コード 1 です。

値そのものは出力しません (端末履歴やチケットに秘密が残らないように)。`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := ".env"
			if len(args) == 1 {
				path = args[0]
			}
			f, err := os.Open(path)
			if err != nil {
				return fmt.Errorf("%s を開けません: %w", path, err)
			}
			defer func() { _ = f.Close() }()

			findings, err := envcheck.Check(f)
			if err != nil {
				return err
			}
			if len(findings) == 0 {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: 指摘はありません\n", path)
				return nil
			}
			for _, x := range findings {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s:%d [%s] %s\n  %s\n  → %s\n",
					path, x.Line, x.Severity, x.Key, x.Reason, x.Hint)
			}
			if envcheck.HasError(findings) {
				return fmt.Errorf("秘密を持つキーに変形の恐れがあります。compose に渡す前に直してください")
			}
			return nil
		},
	}
	return cmd
}
