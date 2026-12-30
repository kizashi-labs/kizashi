package commands

import (
	"os"

	"github.com/spf13/cobra"
)

var (
	serverURL string
	token     string
	outputFmt string
)

var rootCmd = &cobra.Command{
	Use:   "edr-cli",
	Short: "Kizashi CLI",
	Long: `edr-cli は Kizashi の管理用コマンドラインインターフェースです。

エージェント管理、アラート操作、ルール管理などをコマンドラインから実行できます。

設定:
  SERVER_URL 環境変数または --server フラグでAPIサーバーを指定してください。
  EDR_TOKEN 環境変数または --token フラグで認証トークンを指定してください。

例:
  edr-cli agents list
  edr-cli alerts list --severity critical
  edr-cli rules export --format sigma
  edr-cli suppressions audit
  edr-cli check-env .env`,
	Version: "1.0.0",
}

func Execute() error {
	return rootCmd.Execute()
}

func init() {
	defaultURL := os.Getenv("EDR_SERVER_URL")
	if defaultURL == "" {
		defaultURL = "http://localhost:8080"
	}

	rootCmd.PersistentFlags().StringVar(&serverURL, "server", defaultURL, "EDR API サーバーURL ($EDR_SERVER_URL)")
	// ★**既定値に $EDR_TOKEN を入れない。** cobra は誤りのときに使い方を出し、
	// その中に既定値を書き出す。2026-12-04 に `rules publish` が鍵の取り違えで
	// 断ったとき、ログインのトークンが全文で画面（と会話の記録）に出た。
	// 環境変数は authToken() が読むときに引く。
	rootCmd.PersistentFlags().StringVar(&token, "token", "", "認証トークン（省略時は $EDR_TOKEN）")
	// 誤りのたびに使い方を出さない（引数の誤りでないのに長い説明が流れ、
	// 本当の誤りの行が埋もれる）。
	rootCmd.SilenceUsage = true
	rootCmd.PersistentFlags().StringVarP(&outputFmt, "output", "o", "table", "出力フォーマット: table, json, csv")

	// Register sub-commands
	rootCmd.AddCommand(
		newAgentsCmd(),
		newAlertsCmd(),
		newRulesCmd(),
		newUsersCmd(),
		newStatusCmd(),
		newSuppressionsCmd(),
		newCheckEnvCmd(),
	)
}

// baseURL returns the configured server URL
func baseURL() string { return serverURL }

// authToken returns the configured auth token
func authToken() string {
	if token != "" {
		return token
	}
	return os.Getenv("EDR_TOKEN")
}

// outFmt returns the output format
func outFmt() string { return outputFmt }
