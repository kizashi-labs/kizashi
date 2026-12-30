#!/usr/bin/env bash
# CI（docker.yml のデプロイ / attack-live-measure.yml の実機計測）を SSM 経由で動かすための
# AWS 側の準備。**人が 1 回だけ実行する。** 2 回実行しても壊れない（あるものは作り直さない）。
#
#   AWS_PROFILE=... bash deploy/scripts/setup-ci-ssm-deploy.sh
#
# 作るもの（すべて ap-northeast-1 / アカウント 123456789012）:
#   1. S3 バケット edr-ci-transfer-<account>  ── CI と端末のファイル受け渡し。非公開・SSE・1 日で消える
#   2. IAM OIDC プロバイダ token.actions.githubusercontent.com
#   3. IAM ロール edr-ci-deploy-ssm  ── 引き受けられるのはこのリポジトリの main と
#      リリースタグ（v*.*.*）からだけ。できるのは「検証サーバ 1 台に AWS-RunShellScript を
#      送る・結果を読む・取り消す」「Windows の計測端末 1 台に AWS-RunPowerShellScript を
#      送る」「Windows の PoC 端末 1 台に AWS-RunPowerShellScript を送る（auth-canary）」と
#      「上のバケットの ci/ 配下の読み書き」だけ
#   4. GitHub のリポジトリ変数 AWS_DEPLOY_ROLE_ARN / DEPLOY_INSTANCE_ID / CI_TRANSFER_BUCKET /
#      MEASURE_WINDOWS_INSTANCE_ID / CANARY_WINDOWS_INSTANCE_ID
#
# **当てる前に scripts/iam-policy-drift.sh を通すこと。** put-role-policy はポリシー全体を
# 置き換えるので、**AWS 側にあってここに無い文は、流した瞬間に消える**（2026-11-15 に
# 実際に SecurityGroupAuditReadOnly を消した）。この道具が AWS 側と --print-policy /
# --print-trust の出力を Sid 単位で突き合わせる。報告だけで何も書き換えない。
#
# **信頼ポリシーや権限を変えたら、このスクリプトをもう一度実行すること。** 既にあるロールには
# update-assume-role-policy / put-role-policy で上書きするので、再実行がそのまま更新になる。
# リポジトリのファイルを直しただけでは AWS 側は何も変わらない。
#
# 使い終わった DEPLOY_SSH_KEY / DEPLOY_HOST（secrets）は消さない。heartbeat.yml が
# DEPLOY_HOST を使っている。DEPLOY_SSH_KEY は、SSM 経路が CI で通るのを見てから消すこと。
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash が /aws/... などを Windows パスに書き換えないように

ACCOUNT=123456789012
REGION=ap-northeast-1
REPO=kizashi-labs/kizashi
INSTANCE=i-0123456789abcdef0   # edr-server-SV（検証サーバ）
# Windows の計測専用端末 WIN-ENDPOINT-02（docs/ATT&CK検知率測定計画.md §3.1.1）。
# attack-live-measure.yml の live-measure-windows が AWS-RunPowerShellScript を送る。
# 計測専用なので、**計測の経路**で送れるのはこの 1 台だけ。
MEASURE_WINDOWS_INSTANCE=i-0123456789abcdef1
# Windows の開発・PoC 端末 WIN-ENDPOINT-01。auth-canary.yml が週 1 回ここに
# AWS-RunPowerShellScript を送り、意図的に 4625 を起こす（台帳 P4-27）。
# **計測専用の ENDPOINT-02 とは別にする。** 検知率の数字に見張りのノイズを混ぜない
# （docs/ATT&CK検知率測定計画.md §3.1.1）。ワークフロー側にも、両者が同値なら
# 赤で止まる検査が入っている。
CANARY_WINDOWS_INSTANCE=i-0123456789abcdef2
BUCKET="edr-ci-transfer-${ACCOUNT}"
ROLE=edr-ci-deploy-ssm
OIDC_URL=token.actions.githubusercontent.com
OIDC_ARN="arn:aws:iam::${ACCOUNT}:oidc-provider/${OIDC_URL}"

# 当てる JSON は**ここだけ**で組む。印字と適用で同じ関数を通すので、
# 「突き合わせたものと当てたものが違う」が起こらない
# （scripts/iam-policy-drift.sh が --print-policy / --print-trust を読んで AWS 側と比べる）。
emit_trust() {
cat <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow",
 "Principal":{"Federated":"${OIDC_ARN}"},
 "Action":"sts:AssumeRoleWithWebIdentity",
 "Condition":{
   "StringEquals":{"${OIDC_URL}:aud":"sts.amazonaws.com"},
   "StringLike":{"${OIDC_URL}:sub":["repo:${REPO}:ref:refs/heads/main","repo:${REPO}:ref:refs/tags/v*.*.*"]}}}]}
EOF
}

emit_policy() {
cat <<EOF
{"Version":"2012-10-17","Statement":[
 {"Sid":"SendToVerificationServerOnly","Effect":"Allow","Action":"ssm:SendCommand",
  "Resource":["arn:aws:ec2:${REGION}:${ACCOUNT}:instance/${INSTANCE}",
              "arn:aws:ssm:${REGION}::document/AWS-RunShellScript"]},
 {"Sid":"SendPowerShellToMeasurementEndpointOnly","Effect":"Allow","Action":"ssm:SendCommand",
  "Resource":["arn:aws:ec2:${REGION}:${ACCOUNT}:instance/${MEASURE_WINDOWS_INSTANCE}",
              "arn:aws:ssm:${REGION}::document/AWS-RunPowerShellScript"]},
 {"Sid":"SendPowerShellToCanaryEndpointOnly","Effect":"Allow","Action":"ssm:SendCommand",
  "Resource":["arn:aws:ec2:${REGION}:${ACCOUNT}:instance/${CANARY_WINDOWS_INSTANCE}",
              "arn:aws:ssm:${REGION}::document/AWS-RunPowerShellScript"]},
 {"Sid":"ReadCommandResults","Effect":"Allow","Action":["ssm:GetCommandInvocation","ssm:ListCommandInvocations"],"Resource":"*"},
 {"Sid":"ResolveMeasurementHostname","Effect":"Allow","Action":"ssm:DescribeInstanceInformation","Resource":"*"},
 {"Sid":"CancelOwnCommands","Effect":"Allow","Action":"ssm:CancelCommand","Resource":"*"},
 {"Sid":"TransferObjects","Effect":"Allow","Action":["s3:PutObject","s3:GetObject","s3:DeleteObject"],
  "Resource":"arn:aws:s3:::${BUCKET}/ci/*"},
 {"Sid":"ListTransferPrefix","Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::${BUCKET}",
  "Condition":{"StringLike":{"s3:prefix":["ci/*"]}}},
 {"Sid":"SecurityGroupAuditReadOnly","Effect":"Allow",
  "Action":["ec2:DescribeSecurityGroups","ec2:DescribeInstances","ec2:DescribeNetworkInterfaces"],
  "Resource":"*"}]}
EOF
}

# 印字だけ。**AWS を一度も叩かないので、資格情報が無くても通る**（ゲートがこれを使う）。
case "${1-}" in
  --print-policy) emit_policy; exit 0 ;;
  --print-trust)  emit_trust;  exit 0 ;;
  "") : ;;
  *) echo "不明な引数: ${1}（--print-policy / --print-trust のみ）" >&2; exit 2 ;;
esac

[[ "$(aws sts get-caller-identity --query Account --output text)" == "$ACCOUNT" ]] \
  || { echo "アカウントが ${ACCOUNT} ではありません" >&2; exit 1; }

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
# aws.exe（Windows）にも読めるパスにする
fp() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }

echo "== 1. S3 バケット ${BUCKET}"
if aws s3api head-bucket --bucket "$BUCKET" 2>/dev/null; then
  echo "   既にある"
else
  aws s3api create-bucket --bucket "$BUCKET" --region "$REGION" \
    --create-bucket-configuration LocationConstraint="$REGION" >/dev/null
fi
aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-encryption --bucket "$BUCKET" --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
aws s3api put-bucket-lifecycle-configuration --bucket "$BUCKET" --lifecycle-configuration \
  '{"Rules":[{"ID":"expire-1d","Status":"Enabled","Filter":{"Prefix":""},"Expiration":{"Days":1},"AbortIncompleteMultipartUpload":{"DaysAfterInitiation":1}}]}'
cat > "$tmp/bucket-policy.json" <<EOF
{"Version":"2012-10-17","Statement":[{"Sid":"DenyInsecureTransport","Effect":"Deny","Principal":"*",
 "Action":"s3:*","Resource":["arn:aws:s3:::${BUCKET}","arn:aws:s3:::${BUCKET}/*"],
 "Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}
EOF
aws s3api put-bucket-policy --bucket "$BUCKET" --policy "file://$(fp "$tmp/bucket-policy.json")"
aws s3api put-bucket-tagging --bucket "$BUCKET" --tagging 'TagSet=[{Key=Purpose,Value=edr-platform-ci-ssm-transfer}]'

echo "== 2. OIDC プロバイダ"
if aws iam get-open-id-connect-provider --open-id-connect-provider-arn "$OIDC_ARN" >/dev/null 2>&1; then
  echo "   既にある"
else
  aws iam create-open-id-connect-provider --url "https://${OIDC_URL}" --client-id-list sts.amazonaws.com >/dev/null
fi

echo "== 3. IAM ロール ${ROLE}"
# 信頼ポリシー（誰がこのロールを引き受けられるか）。
#
# このロールは検証サーバで **root 権限のコマンドを実行できる**（AWS-RunShellScript は
# root で動く）。なので sub は「main」と「リリースタグ」だけに絞る。
#
# - 以前は refs/tags/* を許していた。これだと**どのコミットに付けたどんなタグでも**
#   （書き込み権限がある人なら、レビューを通っていないブランチの先にでも）
#   ロールを引き受けられ、検証サーバで任意のコマンドを動かせた
# - タグは docker.yml の起動条件（push: tags: ["v*.*.*"]）に合わせて v*.*.* に絞る。
#   IAM の StringLike の * は / も含めて何文字でも一致するので、GitHub の glob より少し広い
#
# ⚠ これだけでは「v1.2.3 というタグを誰でも（書き込み権限があれば）好きなコミットに付けられる」
#   ことは防げない。本当に守るなら、次の 2 つを GitHub 側で設定することを推奨する:
#   1. GitHub Environment（例: verification）を作り、Required reviewers を付ける。
#      ワークフローのジョブに environment: verification を書き、ここの sub を
#      "repo:${REPO}:environment:verification" 1 本に絞る
#      （environment を指定したジョブの sub は ref ではなく environment になる）
#   2. タグ保護のルールセット（対象 v*、作成・更新・削除を管理者に限定）
#   どちらもワークフロー側の変更と同時に入れないと CI が引き受けに失敗するので、ここでは入れていない。
emit_trust > "$tmp/trust.json"
# 権限ポリシー。
# ssm:CancelCommand は、ssm-run.sh が待ちきれなかったとき・ジョブが取り消されたときに、
# 送ったコマンドを止めるために使う（止めないと、CI が諦めた後も端末側で計測やデプロイが
# 走り続け、次の実行と重なる）。CancelCommand はリソース（コマンド ID）で絞れない
# （ID は送るまで分からず、IAM 側にも絞る手段が無い）ので Resource は "*"。
# できるのは「実行中のコマンドを止める」ことだけで、新しく何かを動かすことはできない。
#
# SecurityGroupAuditReadOnly は sg-audit.yml が使う読み取り（2026-09-28 に追加）。
# **この文は一度、手で当てられただけでここに無かった。** 2026-11-15、別の文を足す
# ために下の put-role-policy を流したところ、put-role-policy は**ポリシー全体を
# 置き換える**ので、ここに書かれていないこの文が黙って消えた（sg-audit.yml が
# 権限不足で止まる状態になった。Sid の集合を前後で比べて気づき、同日戻した）。
# **AWS 側にあってここに無い文は、次に誰かがこれを流した瞬間に消える。**
# ポリシーを変えるときは、必ずここを直してから流すこと
# （docs/ops/セキュリティグループの棚卸し.md の「足すだけのつもりで」の注記）。
emit_policy > "$tmp/policy.json"
if aws iam get-role --role-name "$ROLE" >/dev/null 2>&1; then
  aws iam update-assume-role-policy --role-name "$ROLE" --policy-document "file://$(fp "$tmp/trust.json")"
  echo "   既にある（信頼ポリシーを更新）"
else
  aws iam create-role --role-name "$ROLE" --max-session-duration 3600 \
    --description "edr-platform CI: deploy / live-measure via SSM (GitHub OIDC)" \
    --assume-role-policy-document "file://$(fp "$tmp/trust.json")" >/dev/null
fi
aws iam put-role-policy --role-name "$ROLE" --policy-name ssm-deploy \
  --policy-document "file://$(fp "$tmp/policy.json")"
ROLE_ARN="$(aws iam get-role --role-name "$ROLE" --query Role.Arn --output text)"

echo "== 4. GitHub のリポジトリ変数"
gh -R "$REPO" variable set AWS_DEPLOY_ROLE_ARN --body "$ROLE_ARN"
gh -R "$REPO" variable set DEPLOY_INSTANCE_ID  --body "$INSTANCE"
gh -R "$REPO" variable set CI_TRANSFER_BUCKET  --body "$BUCKET"
gh -R "$REPO" variable set MEASURE_WINDOWS_INSTANCE_ID --body "$MEASURE_WINDOWS_INSTANCE"
gh -R "$REPO" variable set CANARY_WINDOWS_INSTANCE_ID  --body "$CANARY_WINDOWS_INSTANCE"

echo
echo "完了: role=${ROLE_ARN} bucket=${BUCKET} instance=${INSTANCE}"
echo "確認: gh -R ${REPO} variable list"
