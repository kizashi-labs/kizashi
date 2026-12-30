#!/bin/bash
# The checks themselves. Runs inside the container started by install-test.sh;
# PKG_FORMAT is "deb" or "rpm".
#
# NOTE: deliberately no `set -o pipefail`. Several checks are of the form
#   cmd | grep -q pattern
# and `grep -q` exits the moment it matches, which can SIGPIPE the writer. With
# pipefail that races into a spurious failure — it did, on Rocky but not Debian,
# which is exactly how long a flaky check can hide. The maintainer scripts under
# test use `set -e` without pipefail for the same reason.
set -u

PASS=0; FAIL=0
ok()   { echo "  [PASS] $*"; PASS=$((PASS+1)); }
bad()  { echo "  [FAIL] $*"; FAIL=$((FAIL+1)); }
step() { echo; echo "=== $* ==="; }

case "${PKG_FORMAT:-deb}" in
    deb)
        PKG=$(ls /pkg/*.deb | head -1)
        install_pkg()   { dpkg -i "$PKG"; }
        reinstall_pkg() { dpkg -i "$PKG" >/dev/null 2>&1; }
        remove_pkg()    { dpkg -r edr-agent; }
        purge_pkg()     { dpkg -P edr-agent >/dev/null 2>&1; }
        SUPPORTS_PURGE=1
        ;;
    rpm)
        PKG=$(ls /pkg/*.rpm | head -1)
        install_pkg()   { rpm -i --nodeps "$PKG"; }
        reinstall_pkg() { rpm -i --nodeps --replacepkgs "$PKG" >/dev/null 2>&1; }
        remove_pkg()    { rpm -e --nodeps edr-agent; }
        purge_pkg()     { rpm -e --nodeps edr-agent >/dev/null 2>&1; }
        SUPPORTS_PURGE=0
        ;;
    *) echo "unknown PKG_FORMAT" >&2; exit 2 ;;
esac
echo "package: $PKG"

step "1. install"
install_pkg && ok "install succeeded" || bad "install failed"

step "2. payload"
for f in /usr/local/bin/edr-agent /usr/local/bin/edr-watchdog \
         /lib/systemd/system/edr-watchdog.service /etc/edr/agent.toml; do
  [ -e "$f" ] && ok "present: $f" || bad "missing: $f"
done
[ -x /usr/local/bin/edr-agent ] && ok "agent is executable" || bad "agent not executable"
# パッケージで入れた印。エージェントはこれを見て自己更新をせず apt / yum に任せる（台帳 P1-13）。
[ -f /usr/local/share/edr/package-managed ] && ok "package-managed marker present (updates go through apt / yum)"   || bad "package-managed marker missing (the agent would try to self-update and fail)"

step "3. service account"
getent passwd edr >/dev/null && ok "user 'edr' created"  || bad "user 'edr' missing"
getent group  edr >/dev/null && ok "group 'edr' created" || bad "group 'edr' missing"

step "4. first-run config (no SERVER_URL provided)"
# The agent id must be generated; the URL must stay empty, because an agent
# pointed at nothing runs happily while connecting to nothing — the failure
# mode most easily mistaken for a working install.
grep -qE '^id[[:space:]]*=[[:space:]]*"[0-9a-f-]{36}"' /etc/edr/agent.toml \
  && ok "agent id generated" || bad "agent id not generated"
grep -qE '^url[[:space:]]*=[[:space:]]*""' /etc/edr/agent.toml \
  && ok "server url left empty (service must stay stopped)" \
  || bad "server url unexpectedly set"
ID_BEFORE=$(grep -E '^id' /etc/edr/agent.toml)

step "5. the binary runs, and advertises the flag preremove probes for"
/usr/local/bin/edr-agent -version && ok "-version works" || bad "-version failed"
HELP=$(/usr/local/bin/edr-agent -help 2>&1 || true)
case "$HELP" in
  *-verify-uninstall*) ok "-verify-uninstall advertised" ;;
  *)                   bad "-verify-uninstall missing" ;;
esac

step "6. upgrade must not regenerate the agent id"
reinstall_pkg
ID_AFTER=$(grep -E '^id' /etc/edr/agent.toml)
[ "$ID_BEFORE" = "$ID_AFTER" ] \
  && ok "agent id preserved across reinstall (dashboard identity kept)" \
  || bad "agent id changed on upgrade: $ID_BEFORE -> $ID_AFTER"

step "7. remove with NO uninstall guard → allowed, state preserved"
remove_pkg && ok "removal allowed when unprotected" || bad "removal blocked with no guard"
[ ! -e /usr/local/bin/edr-agent ] && ok "binaries removed" || bad "binaries still present"
[ ! -e /usr/local/share/edr/package-managed ] && ok "package-managed marker removed with the package"   || bad "package-managed marker left behind (a later script install would never self-update)"
# Regression guard: these directories are created by postinstall, NOT shipped as
# package content. Shipping them made the package manager their owner, and it
# deleted them on removal while postremove claimed they were kept.
[ -d /var/log/edr ] && ok "logs kept (forensic material)" || bad "logs removed on plain remove"
[ -d /var/lib/edr ] && ok "data kept (forensic material)" || bad "data removed on plain remove"

step "8. reinstall and plant an uninstall guard"
reinstall_pkg
# Guard for the password below. iterations=1000 keeps the test fast; Verify
# honours the count stored in the file, so this exercises the real code path.
python3 - <<'PY'
import hashlib, base64, json
salt = b"0123456789abcdef"
digest = hashlib.pbkdf2_hmac("sha256", b"correct horse battery staple", salt, 1000, 32)
json.dump({"version": 1, "algorithm": "pbkdf2-hmac-sha256", "iterations": 1000,
           "salt": base64.b64encode(salt).decode(),
           "digest": base64.b64encode(digest).decode(),
           "updated_at": "2026-08-10T00:00:00Z"},
          open("/etc/edr/uninstall.guard", "w"), indent=2)
PY
chmod 600 /etc/edr/uninstall.guard
ok "guard planted"

step "9. remove WITHOUT the password → must be refused"
# This is the point of the whole exercise: enforcing the password only in
# uninstall.sh would leave `apt remove` / `rpm -e` as the way around it, and on
# a fleet managed by a package manager that is the normal removal path.
if remove_pkg >/tmp/rm1.log 2>&1; then
  bad "removal succeeded without the password — protection bypassed"
else
  ok "removal refused"
fi
[ -x /usr/local/bin/edr-agent ] && ok "agent still installed after refusal" || bad "agent removed despite refusal"

step "10. remove with a WRONG password → must be refused"
if EDR_UNINSTALL_PASSWORD=wrong-password remove_pkg >/tmp/rm2.log 2>&1; then
  bad "removal succeeded with a wrong password"
else
  ok "removal refused with a wrong password"
fi
[ -x /usr/local/bin/edr-agent ] && ok "agent still installed" || bad "agent removed despite refusal"

step "11. remove with the CORRECT password → allowed"
if EDR_UNINSTALL_PASSWORD='correct horse battery staple' remove_pkg >/tmp/rm3.log 2>&1; then
  ok "removal allowed with the correct password"
else
  bad "removal refused with the correct password:"; tail -5 /tmp/rm3.log
fi
[ ! -e /usr/local/bin/edr-agent ] && ok "binaries removed" || bad "binaries still present"

if [ "$SUPPORTS_PURGE" = "1" ]; then
  step "12. purge removes what it says it removes"
  reinstall_pkg
  rm -f /etc/edr/uninstall.guard
  purge_pkg
  [ ! -d /etc/edr ] && ok "purge removed /etc/edr" || bad "purge left /etc/edr"
fi

# ─── 13〜16: mTLS が既定（台帳 P1-13）────────────────────────────────────────
# 以前のパッケージは登録トークンをどこにも置かず、/etc/edr はサービス（User=edr・
# ProtectSystem=strict）から書けなかったので、deb/rpm の端末は一度も登録できなかった。
# 次の手順へ移る前に消す。**deb は purge まで行う。** dpkg -r は conffile の記録を残すので、
# その後に /etc/edr を消して入れ直すと「利用者が消した conffile」と見なされ、agent.toml が
# 戻らない（rpm には無い扱い。製品の不具合ではなく、試験の後片付けの問題）。
clean_pkg() {
  if [ "$SUPPORTS_PURGE" = "1" ]; then purge_pkg; else remove_pkg >/dev/null 2>&1; fi
}
fresh_install() {  # $1.. = enroll.env の行
  rm -rf /etc/edr; mkdir -p /etc/edr
  : > /etc/edr/enroll.env
  for l in "$@"; do echo "$l" >> /etc/edr/enroll.env; done
  install_pkg >/tmp/inst.log 2>&1
}
CA_FP=22:FA:F2:48:6D:1B:FF:FE:9C:E8:79:BD:9A:76:51:93:86:A4:89:AF:89:28:A5:03:04:EE:E7:47:86:69:71:33

step "13. SERVER_URL only (no CA, no token) → refused, url left empty, nothing placed"
fresh_install "SERVER_URL=https://edr.example.com"
grep -qE '^url[[:space:]]*=[[:space:]]*""' /etc/edr/agent.toml \
  && ok "url left empty (service stays stopped)" || bad "url set without CA/token: $(grep '^url' /etc/edr/agent.toml)"
[ ! -e /etc/edr/enrollment.token ] && [ ! -e /etc/edr/ca.crt ] \
  && ok "no token / CA placed" || bad "token or CA left behind by a refusal"
grep -q "refused" /tmp/inst.log && ok "postinstall says why" || bad "refusal not logged"
# 直してから入れ直せば、初回設定をやり直すこと（以前は ID が埋まった時点で二度と試さなかった）。
printf '%s\n' "SERVER_URL=https://edr.example.com" "ENROLLMENT_TOKEN=testtoken-retry" \
  "EDR_CA_CERT_PATH=/test/testdata/ca.crt" > /etc/edr/enroll.env
reinstall_pkg
grep -q '^url .*"https://edr.example.com"' /etc/edr/agent.toml \
  && ok "fixing enroll.env and reinstalling configures it" || bad "a refused install never retries"
clean_pkg

step "13b. enroll.env is data, never shell, and only a root-owned one counts"
fresh_install 'SERVER_URL=$(touch /tmp/pwned-by-enroll-env)' "EDR_INGESTION_TLS=0"
[ ! -e /tmp/pwned-by-enroll-env ] && ok "enroll.env not executed" || bad "postinstall ran code from enroll.env"
clean_pkg
rm -rf /etc/edr; mkdir -p /etc/edr
printf '%s\n' "SERVER_URL=http://edr.example.com" "EDR_INGESTION_TLS=0" > /etc/edr/enroll.env
chown 12345 /etc/edr/enroll.env   # edr（など root 以外）が置き換えた enroll.env
install_pkg >/tmp/inst.log 2>&1
grep -qE '^url[[:space:]]*=[[:space:]]*""' /etc/edr/agent.toml \
  && ok "non-root enroll.env ignored" || bad "used an enroll.env not owned by root"
clean_pkg

step "14. SERVER_URL + ENROLLMENT_TOKEN + CA → mTLS config, files readable/writable by edr only"
fresh_install "SERVER_URL=https://edr.example.com" "ENROLLMENT_TOKEN=testtoken-pkg" \
  "EDR_CA_CERT_PATH=/test/testdata/ca.crt" "EDR_CA_FINGERPRINT=$CA_FP"
grep -q '^url .*"https://edr.example.com"' /etc/edr/agent.toml && ok "url written" || bad "url not written"
grep -q '^ca_cert .*"/etc/edr/ca.crt"' /etc/edr/agent.toml && ok "ca_cert written" || bad "ca_cert missing"
grep -q '^client_cert .*"/etc/edr/agent.crt"' /etc/edr/agent.toml && ok "client_cert written" || bad "client_cert missing"
[ "$(cat /etc/edr/enrollment.token 2>/dev/null)" = "testtoken-pkg" ] && ok "enrollment token placed" || bad "enrollment token not placed"
[ "$(stat -c '%U %a' /etc/edr/enrollment.token 2>/dev/null)" = "edr 600" ] && ok "token is edr 600" \
  || bad "token owner/mode: $(stat -c '%U %a' /etc/edr/enrollment.token 2>/dev/null)"
[ "$(stat -c '%U %a' /etc/edr/agent.toml)" = "edr 600" ] && ok "agent.toml is edr 600 (enrollment rewrites it)" \
  || bad "agent.toml owner/mode: $(stat -c '%U %a' /etc/edr/agent.toml)"
[ "$(stat -c '%U:%G %a' /etc/edr)" = "root:edr 770" ] && ok "/etc/edr is root:edr 770" \
  || bad "/etc/edr owner/mode: $(stat -c '%U:%G %a' /etc/edr)"
# 初回登録がやること（鍵を置く・トークンを消す）を edr として試す。
if setpriv --reuid=edr --regid=edr --init-groups sh -c 'echo k > /etc/edr/agent.key && rm /etc/edr/enrollment.token'; then
  ok "edr can write a key and consume the token in /etc/edr"
else
  bad "edr cannot write in /etc/edr (enrollment would fail)"
fi
grep -q '^ReadWritePaths=.*/etc/edr' /lib/systemd/system/edr-watchdog.service \
  && ok "unit lets the service write /etc/edr (ProtectSystem=strict)" || bad "unit keeps /etc/edr read-only"
clean_pkg

step "15. wrong CA fingerprint → refused"
fresh_install "SERVER_URL=https://edr.example.com" "ENROLLMENT_TOKEN=testtoken-pkg" \
  "EDR_CA_CERT_PATH=/test/testdata/ca.crt" "EDR_CA_FINGERPRINT=$(printf '%064d' 0)"
grep -qE '^url[[:space:]]*=[[:space:]]*""' /etc/edr/agent.toml && [ ! -e /etc/edr/ca.crt ] \
  && ok "refused, nothing placed" || bad "accepted a CA whose fingerprint does not match"
clean_pkg

step "16. plaintext only when written (EDR_INGESTION_TLS=0)"
fresh_install "SERVER_URL=http://edr.example.com" "EDR_INGESTION_TLS=0"
grep -q '^url .*"http://edr.example.com"' /etc/edr/agent.toml && ok "url written" || bad "url not written"
grep -q '^ca_cert' /etc/edr/agent.toml && bad "ca_cert written for plaintext" || ok "no ca_cert"
clean_pkg

echo
echo "==================== ${PKG_FORMAT}: ${PASS} passed, ${FAIL} failed ===================="
[ "$FAIL" -eq 0 ]
