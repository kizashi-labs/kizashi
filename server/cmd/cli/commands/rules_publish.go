package commands

import (
	"crypto/ecdsa"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/rulebundle"
	"github.com/edr-platform/server/internal/signkey"
	"github.com/spf13/cobra"
)

// newRulesPublishCmd builds `edr-cli rules publish`.
//
// **鍵のある機械で、人が叩く。** サーバのプロセスは秘密鍵を持たない
// （台帳 issue_signing_has_no_audit_trail / docs/design/ルール配布設計.md 3-3）。
//
// 手順:
//
//  1. API から有効なルールを取る
//  2. バンドルを組む（版は中身のハッシュ）
//  3. 署名する（**平文の鍵は読まない**。パスフレーズは端末で尋ねる）
//  4. rules.json と rules.json.sig を書き出す
//
// 書き出したものを配布先に置くのは別の手順。**ここでは置かない** ——
// 署名と配置を 1 つのコマンドにすると、鍵のある機械が配布先へ到達できる
// 必要が出てくる。
func newRulesPublishCmd() *cobra.Command {
	var (
		privPath   string
		outDir     string
		allowEmpty bool
		noop       bool
	)
	cmd := &cobra.Command{
		Use:   "publish",
		Short: "有効な YARA ルールを署名付きバンドルに書き出す",
		Long: "API から有効な YARA ルールを取り、版（中身のハッシュ）を付けて\n" +
			"署名し、rules.json と rules.json.sig を書き出します。\n\n" +
			"**平文の鍵では署名しません。** 鍵は PKCS#8 で暗号化してください:\n" +
			"  openssl pkcs8 -topk8 -scrypt -in rules-priv.pem -out rules-priv.enc.pem\n" +
			"  (暗号化したら平文の rules-priv.pem は消すこと)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if privPath == "" {
				return fmt.Errorf("--priv が要ります（暗号化した署名鍵）")
			}
			if noop && allowEmpty {
				return fmt.Errorf("--noop と --allow-empty は同時に使えません（--noop は 1 本の一式を書き出します）")
			}

			// **鍵を先に読む。** 後回しにすると、API から取ってから
			// 「鍵が平文でした」と断ることになり、取得の失敗と鍵の
			// 不備が同じ「publish できない」に見える。
			// 平文なら signkey が断る（パスフレーズも尋ねない）。
			priv, err := signkey.Load(privPath, signkey.Terminal(os.Stdin, os.Stderr))
			if err != nil {
				return fmt.Errorf("署名鍵を読めません: %w", err)
			}
			pub, err := rulebundle.ParseRulesPublicKey()
			if err != nil {
				return err
			}
			if err := checkRulesKey(priv, pub); err != nil {
				return err
			}

			var rules []rulebundle.Rule
			if noop {
				// **DB のルールには触らない。** 戻すときは --noop を付けずに
				// もう一度公開すれば、有効なルールの一式に戻る。
				rules = noopRules()
				fmt.Fprintln(os.Stderr, "警告: 何にも一致しない 1 本（"+noopRuleName+"）だけの一式を書き出します。"+
					"置くと、端末は前の YARA ルールを全部外します（ファイル走査の YARA 検知が止まります）。"+
					"戻すときは --noop を付けずにもう一度公開してください")
			} else {
				rules, err = fetchEnabledYARARules()
				if err != nil {
					return err
				}
			}

			jsonPath, sigPath, err := publishBundle(rules, priv, outDir, allowEmpty, time.Now())
			if err != nil {
				return err
			}
			fmt.Printf("書き出し: %s / %s\n", jsonPath, sigPath)
			fmt.Println("\n**まだ配られていません。** 配布先に置くのは別の手順です。")
			return nil
		},
	}
	cmd.Flags().StringVar(&privPath, "priv", "",
		"暗号化した署名鍵（パスフレーズは端末で尋ねます。平文の鍵は読みません）")
	cmd.Flags().StringVar(&outDir, "out", ".", "rules.json / rules.json.sig の書き出し先")
	cmd.Flags().BoolVar(&allowEmpty, "allow-empty", false,
		"ルールが 0 本でも書き出す（**端末は 0 本の一式を受け取らず、前の一式を使い続けます**）")
	cmd.Flags().BoolVar(&noop, "noop", false,
		"DB のルールを使わず、何にも一致しない 1 本だけの一式を書き出す（**端末の YARA ルールを全部外す**とき）")
	return cmd
}

// 端末の YARA ルールを全部外すための 1 本（台帳 P4-21）。
//
// 端末は 0 本の一式を断る（取得や組み立ての失敗で検知が黙って止まるのを
// 防ぐ。agent の rulebundle.ErrEmptyBundle）。だから「全部外す」は 0 本では
// なく、**何にも一致しない 1 本**で表す。
//
// ★端末の走査器は libyara ではなく自前の実装なので、この形を読めること・
// 何にも一致しないことは agent 側の試験が本物の走査器で確かめている
// （agent/internal/rulebundle/noop_bundle_test.go。名前と本文は同じ文字列）。
// ここを変えるなら、あちらも変えること。
const (
	noopRuleName    = "kizashi_noop"
	noopRuleContent = "rule kizashi_noop { condition: false }"
)

func noopRules() []rulebundle.Rule {
	return []rulebundle.Rule{{Name: noopRuleName, Content: noopRuleContent, Severity: "low"}}
}

// publishBundle guards, builds, signs and writes — in that order.
//
// **断る判断と書き出しを 1 つの関数に閉じ込めてあります。** 分けると、
// 書き出しだけを呼ぶ経路が後から生えて、空のバンドルが素通りします。
// ここを通らずに rules.json を書く道を作らないこと。
//
// 鍵の読み出しは呼び出し側（端末でパスフレーズを尋ねる）。ここは受け取った
// 鍵で署名するだけなので、検査から直接叩けます。
func publishBundle(rules []rulebundle.Rule, priv *ecdsa.PrivateKey, outDir string,
	allowEmpty bool, now time.Time) (jsonPath, sigPath string, err error) {

	// **0 本は既定で断る。**
	//
	// 署名の通った空のバンドルは、配布の口から見れば完全に正当なので 200 で
	// 配られます。**端末は 0 本の一式を断り（agent の rulebundle.ErrEmptyBundle）、
	// 前の一式を使い続けます。** つまり空の一式では端末のルールを外せず、
	// 公開したつもりの変更が届きません（#2277 のレビューで判明。以前ここには
	// 「端末の YARA が空になる」と書いていたが、端末の挙動と合っていなかった）。
	//
	// 0 本になる理由は「本当に全部無効にした」だけではありません。絞り込みの
	// 不具合、認証の失敗で空の配列が返る、別のテナントを見ている、DB がまだ空
	// —— どれも同じ「0 本」に見えます（台帳 feedback_zero_rows_has_three_shapes）。
	// **意図して空にするのと、取れなかったのを区別できるのは人だけ**なので、
	// 明示を求めます。
	// **情報用・誤検知が多いルールは、有効でも入れない。** 正規のバイナリの多くに
	// 一致し、手動スキャンの結果を埋める（rulebundle.Undistributed）。
	// 取得の側（rulebundle.SelectReport）で既に外しているが、ここを直接呼ぶ
	// 経路でも外す。外した本数は黙らずに出す。0 本の判定は外した後の本数で
	// 行う（情報用だけの一式は実質 0 本）。
	rules, dropped := rulebundle.DropUndistributed(rules)
	reportInformational(dropped)
	if err := guardRuleCount(len(rules), allowEmpty); err != nil {
		return "", "", err
	}
	bundle, err := rulebundle.Build(rules, now)
	if err != nil {
		return "", "", err
	}
	// 参照の循環はどの順に並べても解けない（YARA は前方参照を許さない）。
	// ルールは落とさずに入れるが、端末では循環に入ったルールのどれかが
	// 「未定義のルール参照」で読み込まれない。**黙らずに名前を出す。**
	for _, c := range bundle.Cycles {
		fmt.Fprintf(os.Stderr, "警告: ルールの参照が循環しています（端末では一部が未評価になります）: %s\n",
			strings.Join(c, ", "))
	}
	raw, sig, err := rulebundle.Sign(bundle, priv)
	if err != nil {
		return "", "", err
	}

	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return "", "", fmt.Errorf("出力先を作れません: %w", err)
	}
	jsonPath = filepath.Join(outDir, "rules.json")
	sigPath = jsonPath + ".sig"
	if err := os.WriteFile(jsonPath, raw, 0o640); err != nil {
		return "", "", fmt.Errorf("%s を書けません: %w", jsonPath, err)
	}
	if err := os.WriteFile(sigPath, []byte(sig+"\n"), 0o640); err != nil {
		return "", "", fmt.Errorf("%s を書けません: %w", sigPath, err)
	}

	if len(bundle.YARA) == 0 {
		// 明示して空にした場合。**静かに済ませない。**
		fmt.Fprintln(os.Stderr, "警告: ルール 0 本のバンドルを書き出しました。"+
			"端末は 0 本の一式を受け取らず、前の一式を使い続けます（ルールは外れません）")
	}
	fmt.Printf("版: %s\n", bundle.Version)
	fmt.Printf("ルール: %d 本\n", len(bundle.YARA))
	return jsonPath, sigPath, nil
}

// guardRuleCount refuses an empty bundle unless it was asked for explicitly.
//
// **空のバンドルは、配る側からは正しい公開と区別が付きません。** 署名は
// 通り、版も計算でき、口は 200 で配ります。端末は受け取りを断るので検知は
// 止まりませんが、公開した人には「外したはずのルールが動き続ける」ように
// 見えます。0 本の多くは取得の失敗なので、ここで止めて人に確かめさせます。
func guardRuleCount(n int, allowEmpty bool) error {
	if n > 0 || allowEmpty {
		return nil
	}
	return fmt.Errorf("有効な YARA ルールが 0 本です。" +
		"端末は 0 本の一式を受け取らず前の一式を使い続けるので、" +
		"**このまま公開しても端末のルールは外れません**。 " +
		"0 本になる理由は「全部無効にした」だけではありません —— " +
		"絞り込みの不具合、認証の失敗、別のテナントを見ている、DB がまだ空、" +
		"どれも同じ 0 本に見えます。 " +
		"画面で有効なルールを確かめてください。" +
		"それでも 0 本の一式を書き出すなら --allow-empty を付けてください")
}

// fetchEnabledYARARules reads the operator's enabled rules from the API.
//
// **サーバの DB を直接見ない。** CLI は API 越しに動く道具で、DB の接続情報を
// 持たない（持たせると、鍵のある機械が DB へ到達できる必要が出てくる）。
// yaraPageGet は 1 ページを取る（検査で差し替える）。
var yaraPageGet = func(path string, out interface{}) error { return apiGet(path, out) }

// yaraPageSize は 1 回に取る本数。サーバは 200 を上限に丸める（store/yara_rules.go）。
const yaraPageSize = 200

// fetchEnabledYARARules は有効なルールを**全部**取る。
//
// API は既定で 50 本ずつ返す（limit 省略時）。以前はここが 1 回しか取らず、
// 検証環境では有効な 1,227 本のうち**先頭の 50 本だけで署名した一式**ができていた
// （2026-11-07。配る前に本数を数えて気づいた）。配っていれば端末の YARA は黙って
// 96% 減っていた —— 0 本は guardRuleCount が止めるが、途中で切れた一式は止まらない。
//
// total に届くまでページを進め、**取れた本数が total と合わなければ断る**。
func fetchEnabledYARARules() ([]rulebundle.Rule, error) {
	type row struct {
		ID       string   `json:"id"`
		Name     string   `json:"name"`
		Content  string   `json:"content"`
		Severity string   `json:"severity"`
		Tags     []string `json:"tags"`
		Enabled  bool     `json:"enabled"`
	}
	var all []row
	seen := map[string]bool{}
	total := -1
	for offset := 0; ; {
		var resp struct {
			Data  []row `json:"data"`
			Total int   `json:"total"`
		}
		path := fmt.Sprintf("/api/v1/yara-rules?enabled=true&limit=%d&offset=%d", yaraPageSize, offset)
		if err := yaraPageGet(path, &resp); err != nil {
			return nil, fmt.Errorf("ルールを取得できません: %w", err)
		}
		if total < 0 {
			total = resp.Total
		} else if resp.Total != total {
			return nil, fmt.Errorf("取得中にルールの本数が変わりました（%d → %d）。もう一度実行してください", total, resp.Total)
		}
		for _, r := range resp.Data {
			// **同じルールが 2 度来たら断る。** 一覧は updated_at の新しい順なので、
			// 取っている間に 1 本更新されると、次のページで既に取ったものが繰り返され、
			// 更新されたものは前のページへ移って取りこぼす。本数は total と合ったまま
			// なので、本数の照合だけでは欠けた一式を通してしまう（PR #1789 のレビュー）。
			key := r.ID
			if key == "" {
				key = "name:" + r.Name
			}
			if seen[key] {
				return nil, fmt.Errorf("取得中にルールの並びが変わりました（%s が 2 度返りました）。もう一度実行してください", r.Name)
			}
			seen[key] = true
		}
		all = append(all, resp.Data...)
		offset += len(resp.Data)
		if len(resp.Data) == 0 || offset >= total {
			break
		}
	}
	if len(all) != total {
		return nil, fmt.Errorf("有効なルール %d 本のうち %d 本しか取れませんでした。一部だけの一式は作りません", total, len(all))
	}
	// **enabled=true を問い合わせても、返り値をもう一度見る**（Select が
	// 無効と本文の空を落とす）。絞り込みが効いていない API を黙って信じると、
	// 無効なルールを配ってしまう。画面の「公開の状態」も同じ Select を通るので、
	// 版の計算がここと食い違わない。
	cs := make([]rulebundle.Candidate, 0, len(all))
	for _, r := range all {
		cs = append(cs, rulebundle.Candidate{
			Name: r.Name, Content: r.Content, Severity: r.Severity, Tags: r.Tags, Enabled: r.Enabled,
		})
	}
	rules, informational := rulebundle.SelectReport(cs)
	reportInformational(informational)
	return rules, nil
}

// reportInformational は、端末へ配らないルールとして一式から外した本数を出す。
func reportInformational(dropped []string) {
	if len(dropped) == 0 {
		return
	}
	ex := dropped
	if len(ex) > 5 {
		ex = ex[:5]
	}
	fmt.Fprintf(os.Stderr, "配らないルール %d 本（情報用・誤検知が多い。印は PECheck・PEiD・AntiDebug・informational・noisy）は一式に入れません（例: %s）\n",
		len(dropped), strings.Join(ex, ", "))
}

// checkRulesKey refuses a private key whose public half is not the one
// endpoints verify rule bundles with.
//
// **別の鍵でも署名は作れて、書き出しまで成功します。** 端末と api はそれを
// 「署名が合いません」で捨てるので、公開したつもりで何も配られない。
// 2026-12-04（台帳 P4-21 の実機確認）に、更新物（エージェント本体）の鍵
// `priv.enc.pem` で 1,228 本の一式ができ、配る前に検証して気づいた。
// ルールと更新物の鍵を分けたのは設計（docs/design/ルール配布設計.md 3-3）なので、
// 取り違えは署名の前に止める。
func checkRulesKey(priv *ecdsa.PrivateKey, rulesPub *ecdsa.PublicKey) error {
	if priv == nil || rulesPub == nil {
		return fmt.Errorf("署名鍵または検証鍵がありません")
	}
	if !priv.PublicKey.Equal(rulesPub) {
		return fmt.Errorf("この鍵はルール配布用の鍵ではありません（端末が検証に使う RulesPublicKeyPEM と対になりません）。" +
			"更新物（エージェント本体）の鍵を指定していないか確かめてください。ルール用は rules-priv.enc.pem です")
	}
	return nil
}
