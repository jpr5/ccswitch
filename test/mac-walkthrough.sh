#!/usr/bin/env bash
# Walks the Mac test procedure from the handoff brief end to end against the
# REAL security(1), in a throwaway keychain (never the runner's own), with
# stand-in accounts: back up, doctor, the login refusal, add, login (a fake
# 'claude' plays the browser /login), switch both ways, list, MCP server and
# sign-in survive every switch, the CCSWITCH_KC_STDIN_MAX=0 fallback, and the
# back-out. What it cannot cover: a real browser sign-in, Claude Code's own
# /status and /mcp, and the Claude desktop app.
#
# KC_FIXTURE=1 runs it against test/fixtures/security on Linux, only to check
# the script itself.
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

live() { limit 20 security find-generic-password -a "$USER" -s "Claude Code-credentials" -w 2>/dev/null |
         python3 -c "import json,sys;d=json.load(sys.stdin);print($1)" 2>/dev/null || echo MISSING; }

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


# --- The Mac test procedure from the handoff brief, step by step, with
# --- stand-in accounts. A fake 'claude' plays the browser /login.
mkdir -p "$TMP/fakebin"
cat > "$TMP/fakebin/claude" <<'FAKE'
#!/usr/bin/env bash
# Stand-in for 'claude' + '/login' + '/exit': writes the second account's
# login to the live store, as Claude Code does after a browser sign-in.
[ -n "${FAKE_LOGIN:-}" ] || exit 0
seed_login() { eval "$SEED_FN"; seed "$@"; }
seed_login $FAKE_LOGIN
FAKE
chmod +x "$TMP/fakebin/claude"
export PATH="$TMP/fakebin:$PATH"
SEED_FN="$(declare -f seed)"; export SEED_FN

# User-added MCP server + its sign-in, as on a real machine.
python3 - <<'PY'
import json, os
p = os.environ["HOME"] + "/.claude.json"
json.dump({"mcpServers": {"notion": {"type": "http", "url": "https://mcp.notion.com/mcp"}},
           "projects": {"/x": {"allowedTools": []}}}, open(p, "w"), indent=2)
PY
seed UID-C jordan@copilotkit.ai TOK-C
python3 - <<'PY'
# give the live (first) login an MCP sign-in, as /mcp would
import json, os, subprocess
a, s = os.environ["USER"], "Claude Code-credentials"
d = json.loads(subprocess.check_output(["security","find-generic-password","-a",a,"-s",s,"-w"], timeout=60))
d["mcpOAuth"] = {"notion|abc": {"serverName": "notion", "accessToken": "MCP-NOTION"}}
subprocess.check_call(["security","add-generic-password","-U","-a",a,"-s",s,"-X",json.dumps(d).encode().hex()], timeout=60)
PY

echo "1. back up"
cp "$HOME/.claude.json" "$HOME/.claude.json.pre-ccswitch"
if limit 20 security find-generic-password -a "$USER" -s "Claude Code-credentials" -w > "$HOME/claude-cred.bak"; then
  chmod 600 "$HOME/claude-cred.bak"; ok "backup: keychain credential exported"
else bad "backup: keychain credential exported"; fi
check "backup: holds the live login" "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["claudeAiOauth"]["accessToken"])' "$HOME/claude-cred.bak")" "TOK-C"

echo "2. doctor"
doc="$(limit 60 ccswitch doctor 2>&1 || true)"
check "doctor: credential store is the macOS keychain" "$(grep -c 'credential store : macOS keychain' <<<"$doc" || true)" "1"
check "doctor: live credential present" "$(grep -ci 'live credential.*present\|live credential.*ok' <<<"$doc" || true)" "1"

echo "3. login refuses to drop an unstored login (fix 1)"
if refuse="$(limit 60 ccswitch login darkridge 2>&1)"; then bad "login refused"; else ok "login refused"; fi
check "refusal says why and points at add" "$(grep -c "has not stored" <<<"$refuse" || true)$(grep -c "ccswitch add" <<<"$refuse" || true)" "11"
check "refusal kept the live login" "$(live 'd["claudeAiOauth"]["accessToken"]')" "TOK-C"

echo "4. add + login second account"
if limit 120 ccswitch add copilotkit >/dev/null; then ok "add copilotkit"; else bad "add copilotkit"; fi
if FAKE_LOGIN="UID-D jpr5@darkridge.com TOK-D" limit 120 ccswitch login darkridge >/dev/null; then ok "login darkridge"; else bad "login darkridge"; fi
check "after login: live is darkridge" "$(live 'd["claudeAiOauth"]["accessToken"]')" "TOK-D"
check "after login: darkridge got the shared MCP sign-in" "$(live 'd.get("mcpOAuth",{}).get("notion|abc",{}).get("accessToken")')" "MCP-NOTION"

echo "5. switch + list"
if limit 120 ccswitch copilotkit >/dev/null; then ok "switch to copilotkit"; else bad "switch to copilotkit"; fi
check "live is copilotkit" "$(live 'd["claudeAiOauth"]["accessToken"]')" "TOK-C"
check "identity is copilotkit" "$(python3 -c 'import json,os;print(json.load(open(os.environ["HOME"]+"/.claude.json"))["oauthAccount"]["emailAddress"])')" "jordan@copilotkit.ai"
lst="$(limit 60 ccswitch list 2>&1 || true)"
check "list shows both accounts" "$(grep -cE 'copilotkit|darkridge' <<<"$lst" || true)" "2"
if limit 120 ccswitch darkridge >/dev/null; then ok "switch to darkridge"; else bad "switch to darkridge"; fi
check "identity is darkridge" "$(python3 -c 'import json,os;print(json.load(open(os.environ["HOME"]+"/.claude.json"))["oauthAccount"]["emailAddress"])')" "jpr5@darkridge.com"
check "MCP server still configured" "$(python3 -c 'import json,os;print(",".join(json.load(open(os.environ["HOME"]+"/.claude.json"))["mcpServers"]))')" "notion"
check "MCP sign-in still there (no re-auth)" "$(live 'd.get("mcpOAuth",{}).get("notion|abc",{}).get("accessToken")')" "MCP-NOTION"
check "other config untouched" "$(python3 -c 'import json,os;print(list(json.load(open(os.environ["HOME"]+"/.claude.json"))["projects"]))')" "['/x']"

echo "6. stdin fallback knob"
if CCSWITCH_KC_STDIN_MAX=0 limit 120 ccswitch copilotkit >/dev/null; then ok "switch with CCSWITCH_KC_STDIN_MAX=0"; else bad "switch with CCSWITCH_KC_STDIN_MAX=0"; fi
check "  live is copilotkit" "$(live 'd["claudeAiOauth"]["accessToken"]')" "TOK-C"

echo "7. back out"
rm -rf "$CCSWITCH_HOME"
cp "$HOME/.claude.json.pre-ccswitch" "$HOME/.claude.json"
limit 20 security add-generic-password -U -a "$USER" -s "Claude Code-credentials" -X "$(printf '%s' "$(cat "$HOME/claude-cred.bak")" | od -An -v -tx1 | tr -d ' \n')"
check "restore: original login back" "$(live 'd["claudeAiOauth"]["accessToken"]')" "TOK-C"
check "restore: original MCP sign-in back" "$(live 'd.get("mcpOAuth",{}).get("notion|abc",{}).get("accessToken")')" "MCP-NOTION"
check "restore: original config back" "$(cmp -s "$HOME/.claude.json" "$HOME/.claude.json.pre-ccswitch" && echo same)" "same"
rm -f "$HOME/claude-cred.bak"

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
