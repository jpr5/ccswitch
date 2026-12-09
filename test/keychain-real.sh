#!/usr/bin/env bash
# Exercises the macOS keychain backend against the REAL security(1), in a
# throwaway keychain, so it never touches the runner's (or anyone's) login
# keychain. Meant for a macOS CI runner; refuses to run anywhere else.
#
# What it settles that test/keychain.sh (fixture) cannot:
#   1. the longest line 'security -i' really accepts on stdin, which
#      KC_STDIN_MAX in bin/ccswitch is an estimate of;
#   2. whether 'security -i' reports a failed command in its exit status
#      (cred_write relies on that to die instead of silently not writing);
#   3. a real add -> switch -> switch round trip, small and oversized.
#
# KC_FIXTURE=1 runs the same script against test/fixtures/security on Linux,
# only to check the script itself.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
export NO_COLOR=1

# Run a command with a time limit (macOS has no timeout(1)); 124 on expiry.
limit() { local s=$1; shift; perl -e 'alarm shift; exec @ARGV or exit 127' "$s" "$@" || { r=$?; [ $r -eq 142 ] && return 124; return $r; }; }

pass=0; fail=0
ok()   { pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }
note() { printf '  note %s\n' "$1"; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (want '$3', got '$2')"; fi; }

if [ -n "${KC_FIXTURE:-}" ]; then
  mkdir -p "$TMP/bin"
  printf '#!/usr/bin/env bash\nprintf "Darwin\\n"\n' > "$TMP/bin/uname"; chmod +x "$TMP/bin/uname"
  export PATH="$TMP/bin:$ROOT/test/fixtures:$PATH"
  export FAKE_KEYCHAIN="$TMP/keychain"
  trap 'rm -rf "$TMP"' EXIT
else
  [ "$(uname)" = "Darwin" ] || { echo "macOS only (set KC_FIXTURE=1 to dry-run)"; exit 1; }
  KC="$TMP/ccswitch-test.keychain-db"
  REAL_HOME="$HOME"
  # security(1) reads the keychain search list and default from the
  # preferences under $HOME, and the test runs ccswitch with a throwaway
  # HOME. So point BOTH homes at the throwaway keychain; with only the real
  # one set, every write from the throwaway HOME hangs waiting to create a
  # login keychain (seen on macos-15).
  kc_setup() {
    security list-keychains -d user -s "$KC"
    security default-keychain -d user -s "$KC"
  }
  OLD_LIST="$(security list-keychains -d user | tr -d '"' | xargs)"
  OLD_DEFAULT="$(security default-keychain -d user | tr -d '"' | xargs)"
  restore() {
    # shellcheck disable=SC2086
    HOME="$REAL_HOME" security list-keychains -d user -s $OLD_LIST >/dev/null 2>&1 || true
    HOME="$REAL_HOME" security default-keychain -d user -s "$OLD_DEFAULT" >/dev/null 2>&1 || true
    HOME="$REAL_HOME" security delete-keychain "$KC" >/dev/null 2>&1 || true
    rm -rf "$TMP"
  }
  trap restore EXIT
  security create-keychain -p ccswitch-test "$KC"
  security set-keychain-settings "$KC"            # no auto-lock
  security unlock-keychain -p ccswitch-test "$KC"
  kc_setup
fi

export HOME="$TMP/home" CCSWITCH_HOME="$TMP/vault" USER="ccswitch-ci"
mkdir -p "$HOME/.claude"
unset XDG_CONFIG_HOME CCSWITCH_BACKEND CLAUDE_CONFIG_DIR CLAUDE_SECURESTORAGE_CONFIG_DIR
export PATH="$ROOT/bin:$PATH"

if [ -z "${KC_FIXTURE:-}" ]; then
  mkdir -p "$HOME/Library/Preferences" "$HOME/Library/Keychains"
  kc_setup
  echo "  keychain: $(security default-keychain -d user | xargs)"
  # Fail fast, with context, if a plain write cannot reach the test keychain.
  if ! limit 20 security add-generic-password -U -a ccswitch-ci -s ccswitch-preflight -w ok "$KC" >/dev/null 2>&1 \
     || [ "$(limit 20 security find-generic-password -a ccswitch-ci -s ccswitch-preflight -w 2>/dev/null)" != ok ]; then
    echo "  preflight: cannot write/read the test keychain without a prompt"
    security list-keychains -d user || true
    exit 1
  fi
  security delete-generic-password -a ccswitch-ci -s ccswitch-preflight >/dev/null 2>&1 || true
fi

echo "ccswitch real-keychain test ($(command -v security))"

# --- 1+2. probe security -i ------------------------------------------------
probe_ok() {  # $1=line length -> 0 if a line that long is accepted AND stored
  local svc="ccswitch-probe" acct="probe" pre hexlen want
  pre="add-generic-password -U -a \"$acct\" -s \"$svc\" -X \"\""
  hexlen=$(( $1 - ${#pre} )); hexlen=$(( hexlen - hexlen % 2 ))
  [ "$hexlen" -gt 0 ] || return 1
  want="$(head -c $((hexlen / 2)) /dev/zero | tr '\0' 'x')"
  printf 'add-generic-password -U -a "%s" -s "%s" -X "%s"\n' "$acct" "$svc" \
    "$(printf '%s' "$want" | od -An -v -tx1 | tr -d ' \n')" | limit 20 security -i >/dev/null 2>&1 || true
  [ "$(limit 20 security find-generic-password -a "$acct" -s "$svc" -w 2>/dev/null)" = "$want" ]
}
reset_probe() { security delete-generic-password -a probe -s ccswitch-probe >/dev/null 2>&1 || true; }

lo=64; hi=16384
reset_probe
if ! probe_ok "$lo"; then
  bad "security -i accepts even a short line on stdin"
else
  while [ $((hi - lo)) -gt 2 ]; do
    mid=$(( (lo + hi) / 2 ))
    reset_probe
    if probe_ok "$mid"; then lo=$mid; else hi=$mid; fi
  done
  note "security -i longest accepted line: about $lo chars"
  echo "SECURITY_I_MAX=$lo" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
  default_max=4000
  if [ "$lo" -ge "$default_max" ]; then ok "KC_STDIN_MAX default ($default_max) fits"
  else bad "KC_STDIN_MAX default ($default_max) exceeds what security -i accepts ($lo)"; fi
fi
reset_probe

# Does a command that fails inside 'security -i' fail the process?
if printf 'find-generic-password -a nobody -s ccswitch-no-such-item\n' | limit 20 security -i >/dev/null 2>&1; then
  note "security -i exits 0 when its command fails - cred_write cannot rely on the exit status"
  echo "SECURITY_I_EXIT_ON_ERROR=0" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
  bad "security -i reports command failure in its exit status"
else
  ok "security -i reports command failure in its exit status"
fi

# --- 3. real round trip ------------------------------------------------------
seed() {  # $1=uid $2=email $3=token [$4=extra mcp token length]
  python3 - "$@" <<'PY'
import hashlib, json, os, subprocess, sys, time
uid, email, tok = sys.argv[1:4]
big = int(sys.argv[4]) if len(sys.argv) > 4 else 0
p = os.environ["HOME"] + "/.claude.json"
d = json.load(open(p)) if os.path.exists(p) else {}
d["userID"] = uid; d["oauthAccount"] = {"emailAddress": email}
json.dump(d, open(p, "w"), indent=2)
cred = {"claudeAiOauth": {"accessToken": tok, "refreshToken": "r-" + tok,
        "scopes": ["user:inference", "user:profile"],
        "expiresAt": int((time.time() + 9 * 3600) * 1000),
        # Each real login ends on its own date, and ccswitch tells logins apart
        # by it, so give each email its own end date (same scheme as keychain.sh).
        "refreshTokenExpiresAt": int((time.time() + 28 * 86400 + int(hashlib.sha256(email.encode()).hexdigest()[:8], 16) % 43200 + 600) * 1000)}}
if big:
    cred["mcpOAuth"] = {"big|k": {"serverName": "big", "accessToken": "B" * big}}
subprocess.check_call(["security", "add-generic-password", "-U", "-a", os.environ["USER"],
                       "-s", "Claude Code-credentials", "-X", json.dumps(cred).encode().hex()],
                      timeout=60)
PY
}
live() { limit 20 security find-generic-password -a "$USER" -s "Claude Code-credentials" -w 2>/dev/null |
         python3 -c "import json,sys;d=json.load(sys.stdin);print($1)" 2>/dev/null || echo MISSING; }

seed UID-A a@example.com TOK-A
limit 120 ccswitch add alpha >/dev/null
seed UID-B b@example.net TOK-B
limit 120 ccswitch add beta >/dev/null
if limit 120 ccswitch alpha --force >/dev/null; then ok "switch to alpha"; else bad "switch to alpha"; fi
check "real keychain holds alpha's login" "$(live 'd["claudeAiOauth"]["accessToken"]')" "TOK-A"
if limit 120 ccswitch beta --force >/dev/null; then ok "switch to beta"; else bad "switch to beta"; fi
check "real keychain holds beta's login" "$(live 'd["claudeAiOauth"]["accessToken"]')" "TOK-B"

# An oversized credential (MCP tokens make the blob grow) must still arrive.
seed UID-B b@example.net TOK-B 6000
if limit 120 ccswitch alpha --force >/dev/null; then ok "switch with oversized credential"; else bad "switch with oversized credential"; fi
check "oversized: alpha's login" "$(live 'd["claudeAiOauth"]["accessToken"]')" "TOK-A"
check "oversized: mcp token intact" "$(live 'len(d["mcpOAuth"]["big|k"]["accessToken"])')" "6000"

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
