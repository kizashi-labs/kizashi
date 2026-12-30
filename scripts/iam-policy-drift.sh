#!/usr/bin/env bash
# iam-policy-drift.sh — CI の OIDC ロールについて、**AWS 側の実物**と
# **deploy/scripts/setup-ci-ssm-deploy.sh が当てようとしている内容**を突き合わせる。
# 報告だけで、AWS 側も手元も何も書き換えない。
#
#   scripts/iam-policy-drift.sh            # 突き合わせる
#   scripts/iam-policy-drift.sh --json     # 差分の生データも出す
#
# 終了コード: 0 = 一致 / 1 = ずれている / 2 = 使い方の誤り / 3 = 測れない（資格情報など）
#
# **当てる前にこれを通すこと。** aws iam put-role-policy は**ポリシー全体を
# 置き換える**ので、AWS 側にあってスクリプトに無い文は、誰かがスクリプトを流した
# 瞬間に消える。「足す」操作は存在しない。
#
# なぜ要るか（2026-11-15 実測、本番のこのロール）:
#   auth-canary 用の 1 文を足すため setup-ci-ssm-deploy.sh を流したところ、
#   **SecurityGroupAuditReadOnly が消えた**。この文は 2026-09-28 に sg-audit.yml の
#   ために**手で当てられただけで、スクリプトには入っていなかった**。
#
#     消えた Sid: ['SecurityGroupAuditReadOnly']
#     増えた Sid: ['SendPowerShellToCanaryEndpointOnly']
#
#   docs/ops/セキュリティグループの棚卸し.md は「足すだけのつもりで新しい文を 1 つ渡すと
#   CI のデプロイが止まります」と警告していたが、それは**手で put-role-policy を打つとき**
#   の話として書かれていた。正であるはずの provision スクリプトを流すときにも同じことが
#   起きる。気づけたのは、当てる前に get-role-policy を控えて Sid を比べたからで、
#   **気づける仕組みは無かった。** これがその仕組み。
#
# 読むだけの権限で動く（iam:GetRolePolicy / iam:GetRole）。CI では動かさない
# —— CI のロールに IAM の読み取りを足すと、守ろうとしている境界そのものが広がる。
set -uo pipefail

ROLE=edr-ci-deploy-ssm
POLICY=ssm-deploy
WANT_JSON=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json) WANT_JSON=1; shift ;;
    -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
    *) echo "不明な引数: $1（--help を参照）" >&2; exit 2 ;;
  esac
done

here="$(cd "$(dirname "$0")" && pwd)"
# IAM_SETUP_SCRIPT は**この道具自身を試すため**にある（わざとずらした写しを指して、
# 本当に赤くなるかを確かめる）。普段は指定しない。
setup="${IAM_SETUP_SCRIPT:-$here/../deploy/scripts/setup-ci-ssm-deploy.sh}"
[[ -f "$setup" ]] || { echo "見つかりません: $setup" >&2; exit 2; }

command -v aws >/dev/null || { echo "aws が見つかりません（測れません）" >&2; exit 3; }
command -v python3 >/dev/null && PY=python3 || PY=python
command -v "$PY" >/dev/null || { echo "python が見つかりません（測れません）" >&2; exit 3; }

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

# スクリプトが当てようとしている内容。**AWS を叩かないので資格情報は要らない。**
bash "$setup" --print-policy > "$tmp/want-policy.json" || {
  echo "setup-ci-ssm-deploy.sh --print-policy が失敗しました（測れません）" >&2; exit 3; }
bash "$setup" --print-trust  > "$tmp/want-trust.json"  || {
  echo "setup-ci-ssm-deploy.sh --print-trust が失敗しました（測れません）" >&2; exit 3; }

# AWS 側の実物。
if ! aws iam get-role-policy --role-name "$ROLE" --policy-name "$POLICY" \
       --query PolicyDocument --output json > "$tmp/have-policy.json" 2>"$tmp/err"; then
  echo "AWS 側のポリシーを読めませんでした（測れません）:" >&2
  sed 's/^/  /' "$tmp/err" >&2
  exit 3
fi
if ! aws iam get-role --role-name "$ROLE" \
       --query Role.AssumeRolePolicyDocument --output json > "$tmp/have-trust.json" 2>"$tmp/err"; then
  echo "AWS 側の信頼ポリシーを読めませんでした（測れません）:" >&2
  sed 's/^/  /' "$tmp/err" >&2
  exit 3
fi

# Windows のコンソール（cp932）でも日本語が化けないように
PYTHONIOENCODING=utf-8 PY_WANT_JSON="$WANT_JSON" "$PY" - "$tmp" <<'PYEOF'
# 比べ方の注意:
#   - JSON の**文字列として**比べない。空白・改行・キーの順・一要素の配列と
#     素の文字列（"Action":"x" と "Action":["x"]）はどれも意味を変えないのに差として出る。
#     AWS も返すときに正規化するので、文字列比較は毎回「ずれている」と言う。
#   - だから Sid で突き合わせ、中身は**正規化してから**比べる。
import json, os, sys, traceback

tmp = sys.argv[1]
want_json = os.environ.get("PY_WANT_JSON") == "1"

class Unmeasurable(Exception):
    """**「測れない」と「ずれている」を混ぜない。** 想定外の形で落ちて exit 1 を
    返すと、呼ぶ側は「差がある」と読む。終了コードを分ける（3 = 測れない）。"""

def load(p):
    with open(os.path.join(tmp, p), encoding="utf-8") as f:
        return json.load(f)

def norm(v):
    """意味を変えない差を消す。1 要素の配列は素の値へ、配列は並べ替える。"""
    if isinstance(v, dict):
        return {k: norm(v[k]) for k in sorted(v)}
    if isinstance(v, list):
        items = [norm(x) for x in v]
        if len(items) == 1:
            return items[0]
        return sorted(items, key=lambda x: json.dumps(x, sort_keys=True, ensure_ascii=False))
    return v

def statements(doc, where):
    """Statement は**配列でなくオブジェクト 1 個**でも正当な IAM 表現。
    そのまま回すとキー（"Sid" などの文字列）を文として扱って落ちる。"""
    st = doc.get("Statement")
    if isinstance(st, dict):
        return [st]
    if st is None:
        return []
    if not isinstance(st, list) or any(not isinstance(x, dict) for x in st):
        raise Unmeasurable("%s の Statement が配列でもオブジェクトでもありません" % where)
    return st

def by_sid(doc, where):
    out, nosid = {}, []
    for st in statements(doc, where):
        sid = st.get("Sid")
        if sid is None:
            nosid.append(norm(st))
        else:
            out[sid] = norm(st)
    return out, nosid

try:
    want, want_nosid = by_sid(load("want-policy.json"), "スクリプト")
    have, have_nosid = by_sid(load("have-policy.json"), "AWS 側")

    print("== CI の OIDC ロール edr-ci-deploy-ssm / ポリシー ssm-deploy")
    print("   スクリプトが当てる文: %d  AWS 側の文: %d" % (len(want) + len(want_nosid),
                                                           len(have) + len(have_nosid)))

    bad = False

    # これが本題。**消える文**なので、いちばん上に出す。
    lost = sorted(set(have) - set(want))
    if lost:
        bad = True
        print()
        print("!! AWS 側にあって、スクリプトに無い文（**次に流した人が消す**）:")
        for sid in lost:
            print("   - " + sid)
            print("     " + json.dumps(have[sid], ensure_ascii=False))
        print("   直し方: この文を setup-ci-ssm-deploy.sh の emit_policy に書く")
        print("           （AWS 側へ手で足し直すだけでは、また同じことが起きる）")

    added = sorted(set(want) - set(have))
    if added:
        bad = True
        print()
        print("-- スクリプトにあって、AWS 側に無い文（**まだ当てていない**）:")
        for sid in added:
            print("   + " + sid)
        print("   直し方: bash deploy/scripts/setup-ci-ssm-deploy.sh を流す")

    changed = sorted(sid for sid in set(want) & set(have) if want[sid] != have[sid])
    if changed:
        bad = True
        print()
        print("~~ 同じ Sid で中身が違う文:")
        for sid in changed:
            print("   " + sid)
            print("     スクリプト: " + json.dumps(want[sid], ensure_ascii=False))
            print("     AWS 側    : " + json.dumps(have[sid], ensure_ascii=False))

    # Sid の無い文は突き合わせられない（どれとどれが対応するか決められない）。
    # **「差が無い」ではなく「測れない」として出す。**
    if want_nosid or have_nosid:
        bad = True
        print()
        print("?? Sid の無い文があります（突き合わせられません。Sid を付けてください）:")
        print("   スクリプト %d 件 / AWS 側 %d 件" % (len(want_nosid), len(have_nosid)))

    # 信頼ポリシー。誰が引き受けられるかなので、中身まで比べる。
    wt = norm(load("want-trust.json"))
    ht = norm(load("have-trust.json"))
    print()
    if wt == ht:
        print("== 信頼ポリシー: 一致")
    else:
        bad = True
        print("!! 信頼ポリシーが違います（**誰が引き受けられるか**が変わります）:")
        print("   スクリプト: " + json.dumps(wt, ensure_ascii=False))
        print("   AWS 側    : " + json.dumps(ht, ensure_ascii=False))

    if want_json:
        print()
        print("-- 生データ")
        print(json.dumps({"want": want, "have": have, "want_trust": wt, "have_trust": ht},
                         ensure_ascii=False, indent=1, sort_keys=True))

    print()
    if bad:
        print("結論: **ずれています。** 当てる前に上を直すこと")
        sys.exit(1)
    print("結論: 一致しています（スクリプトを流しても何も消えません）")
except Unmeasurable as e:
    print("測れません: %s" % e, file=sys.stderr)
    sys.exit(3)
except SystemExit:
    raise
except Exception:
    traceback.print_exc()
    print("測れません: 想定外の形でした（上の traceback）", file=sys.stderr)
    sys.exit(3)
PYEOF
exit $?
