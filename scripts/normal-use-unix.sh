#!/usr/bin/env bash
# The macOS/Linux side of installer/normal-use.ps1: the last release installed
# the way people install it, ABA updating itself to this build (what the
# service does once it has downloaded and verified a release: the new program
# in the updates folder runs `update apply`), then the computer used normally
# (browsers, Firefox's very first start, git, the file manager). No program
# may be frozen, and nothing may be raised beyond a quiet "looks legitimate"
# note.
#
#   scripts/normal-use-unix.sh <older release: ABA-macOS.pkg | aba_<tag>_linux_<arch>> <this build's aba>
#
# A THROWAWAY machine only (CI runners): it installs a root service, writes
# macOS's privacy database (System Integrity Protection is off on GitHub's
# Macs) and plants baits in this user's home folder.
set -uo pipefail

abs() { (cd "$(dirname "$1")" && echo "$(pwd)/$(basename "$1")"); }
USAGE="usage: normal-use-unix.sh <older release> <this build of aba>"
PREV=$(abs "${1:?$USAGE}")
NEW=$(abs "${2:?$USAGE}")
OS=$(uname)
if [ "$OS" = Darwin ]; then
  SUPPORT="/Library/Application Support/File Access Monitor"
  DATA="$SUPPORT/Data"
  UPD="$SUPPORT/Updates"
  LABEL=com.fileaccessmonitor.service
else
  DATA=/var/lib/file-access-monitor
  UPD=/usr/local/lib/file-access-monitor/updates
fi
APPS="chrome|Google Chrome|firefox|Safari|git"
say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '   \033[32mok\033[0m  %s\n' "$*"; }
warn() { printf '::warning::%s\n' "$*"; }
fail() {
  printf '\n\033[31mFAILED: %s\033[0m\n' "$*" >&2
  sudo aba release >/dev/null 2>&1 || true
  printf '\n---- alerts ----\n'; alerts | jq -c '.[] | {id, tier, status, title, image: .process.image, reasons: .verdict.reasons, actions: [.actions[]? | {action, ok}]}' 2>/dev/null || true
  printf '\n---- service.log ----\n'; sudo tail -n 150 "$DATA/service.log" 2>/dev/null || true
  for f in "${LOGS:-/nonexistent}"/*.log; do [ -s "$f" ] && { printf '\n---- %s ----\n' "$(basename "$f")"; tail -n 40 "$f"; }; done
  ps -axo pid,stat,args 2>/dev/null | grep -i -E 'chrome|firefox|safari|xvfb' | grep -v grep | cut -c1-160 | head -20
  ls -laR "$HOME/.mozilla" "$HOME/.config/mozilla" "$HOME/snap/firefox" 2>&1 | head -40
  command -v firefox && ls -la "$(command -v firefox)"
  exit 1
}
check() { local m=$1; shift; "$@" >/dev/null 2>&1 && ok "$m" || fail "$m"; }
wait_until() { local s=$1; shift; local end=$((SECONDS + s)); while [ $SECONDS -lt $end ]; do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
state()  { sudo cat "$DATA/state.json"; }
config() { sudo cat "$DATA/config.json"; }
alerts() { sudo sh -c "cat '$DATA'/alerts/*.json 2>/dev/null" | jq -s 'sort_by(.id)'; }
baits()  { state | jq -r '[.baits[]?.files[]?.path] | sort | .[]'; }
running() { if [ "$OS" = Darwin ]; then sudo launchctl print system/$LABEL 2>/dev/null | grep -q 'state = running'; else systemctl is-active --quiet file-access-monitor.service; fi; }
installed_aba() { readlink -f "$(command -v aba)" 2>/dev/null || python3 -c 'import os,sys;print(os.path.realpath(sys.argv[1]))' "$(command -v aba)"; }
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
# (Newer Firefox on Linux keeps new profiles in ~/.config/mozilla.)
firefox_dirs() { if [ "$OS" = Darwin ]; then echo "$HOME/Library/Application Support/Firefox"; else echo "$HOME/.mozilla/firefox"; echo "$HOME/.config/mozilla/firefox"; echo "$HOME/snap/firefox/common/.mozilla/firefox"; fi; }
# Firefox made its folder and is running. (Not a particular file in it:
# where newer versions put which file keeps changing.)
# (A loop, not a pipeline: with pipefail, the loop's last test failing for a
# folder that isn't there would fail the whole pipeline.)
firefox_any() { local d; while read -r d; do [ -n "$(ls -A "$d" 2>/dev/null)" ] && return 0; done < <(firefox_dirs); return 1; }
firefox_profile() { pgrep -f -i firefox >/dev/null && firefox_any; }

# Programs are started the way a person starts them: on a Mac through
# LaunchServices (`open`), on Linux on a virtual screen, detached from this
# script either way.
CHROME_ARGS=(--no-first-run --no-default-browser-check)
LOGS=$(mktemp -d /tmp/aba-normal-use.XXXXXX)
# Every step that talks to the desktop gets a time limit (macOS has no
# `timeout`): a prompt nobody can answer must fail the run, not hang it.
limit() { local s=$1; shift; perl -e 'alarm shift; exec @ARGV' "$s" "$@"; }
if [ "$OS" = Linux ]; then
  command -v Xvfb >/dev/null || timeout 300 sudo apt-get install -y -qq -o Acquire::Retries=3 xvfb >/dev/null || { echo "no Xvfb" >&2; exit 1; }
  # One virtual screen for every app, like a desktop session.
  export DISPLAY=:99
  (setsid Xvfb :99 -screen 0 1280x800x24 >"$LOGS/xvfb.log" 2>&1 < /dev/null &)
  sleep 2
fi
start_app() { # name url...
  local name=$1; shift
  if [ "$OS" = Darwin ]; then
    case $name in
      chrome)  limit 30 open -na "Google Chrome" --args "${CHROME_ARGS[@]}" "$@" ;;
      firefox) limit 30 open -a Firefox "$@" ;;
      safari)  limit 30 open -a Safari "$@" ;;
    esac || warn "open $name didn't return in time"
  else
    case $name in
      chrome)  (setsid nohup google-chrome "${CHROME_ARGS[@]}" "$@" >>"$LOGS/chrome.log" 2>&1 < /dev/null &) ;;
      firefox) (setsid nohup firefox "$@" >>"$LOGS/firefox.log" 2>&1 < /dev/null &) ;;
    esac
  fi
  ok "started $name"
}
quit_apps() {
  # (Not `osascript -e 'quit app'`: that asks for Automation permission and
  # waits for a click that never comes.)
  pkill -f -i 'google-chrome|Google Chrome|firefox|Safari' >/dev/null 2>&1 || true
}
has_firefox() { if [ "$OS" = Darwin ]; then [ -d /Applications/Firefox.app ]; else command -v firefox >/dev/null; fi; }

# =====================================================================
say "Before ABA: the apps people have are there"
command -v jq >/dev/null || fail "jq is needed"
mkdir -p "$HOME/Documents" "$HOME/Downloads" "$HOME/Desktop"
if [ "$OS" = Darwin ]; then
  csrutil status | grep -q disabled || fail "System Integrity Protection is on: a throwaway Mac with it off is needed"
  # Full Disk Access is a switch only the person at the screen can flip; with
  # System Integrity Protection off, root can write it ahead of the install.
  sudo sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" "INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version, indirect_object_identifier, flags, last_modified) VALUES ('kTCCServiceSystemPolicyAllFiles', '$LABEL', 0, 2, 4, 1, 'UNUSED', 0, CAST(strftime('%s','now') AS INTEGER));" \
    || fail "couldn't write the privacy database"
  ok "Full Disk Access granted ahead of the install"
fi
HAS_FF=0; has_firefox && HAS_FF=1
HAS_CHROME=0
if [ "$OS" = Darwin ]; then [ -d "/Applications/Google Chrome.app" ] && HAS_CHROME=1; else command -v google-chrome >/dev/null && HAS_CHROME=1; fi
[ $HAS_CHROME = 1 ] && ok "Chrome is here" || warn "no Chrome on this machine (Google makes none for Linux on Arm): its part is skipped"
if [ "$OS" = Darwin ]; then
  # Apps installed on these Macs by a script still carry the "downloaded from
  # the internet" mark: their first start would wait on Gatekeeper's "Are
  # you sure you want to open it?" for a click nobody can give here. A person
  # clicks Open once; this does the same.
  sudo xattr -dr com.apple.quarantine /Applications/Firefox.app "/Applications/Google Chrome.app" 2>/dev/null || true
else
  # Ubuntu 24.04 lets only apps with an AppArmor profile make the user
  # namespaces their sandbox needs; the Firefox on these machines has none,
  # and exits. A desktop's Firefox package comes with one.
  sudo sysctl -qw kernel.apparmor_restrict_unprivileged_userns=0 2>/dev/null || true
fi
[ $HAS_FF = 1 ] && ok "Firefox is here" || warn "no Firefox on this machine: its first start isn't tested here"
firefox_dirs | while read -r d; do rm -rf "$d"; done
firefox_any && fail "Firefox still has a profile" || ok "Firefox has never been started here (its first start comes with ABA on)"
# Chrome is used once before ABA arrives, so ABA plants its fake profile in it
# and Firefox's first start finds a profile to offer an import from.
[ $HAS_CHROME = 1 ] && start_app chrome https://example.com/
sleep 15
quit_apps

# =====================================================================
say "The last release installs, the way people install it"
if [ "$OS" = Darwin ]; then
  sudo installer -pkg "$PREV" -target / >/dev/null || fail "the older package didn't install"
  ok "installed the package $(basename "$PREV")"
else
  chmod +x "$PREV"
  sudo "$PREV" install --yes --preset balanced --learning 0 --auto-update=false || fail "the older release's install"
fi
sudo aba update auto off >/dev/null 2>&1 || true
check "its service is running" wait_until 60 running
OLD=$(aba --version | awk '{print $NF}')
ok "installed $OLD"
check "baits planted" wait_until 90 bash -c "[ \$(sudo cat '$DATA/state.json' | jq '[.baits[]?.files[]?] | length') -ge 5 ]"
sleep 5
BAITS_BEFORE=$(baits)
CFG_BEFORE=$(config)

# =====================================================================
say "ABA updates itself to this build"
sudo mkdir -p "$UPD"
sudo cp "$NEW" "$UPD/aba-ci-update"
sudo chmod 755 "$UPD/aba-ci-update"
sudo "$UPD/aba-ci-update" update apply --file "$UPD/aba-ci-update" --from "$OLD" || fail "update apply"
check "the service is running" wait_until 60 running
# (By version, not by bytes: on a Mac the program is signed again in its
# bundle once it's in place.)
check "the installed aba is this build ($("$NEW" --version | awk '{print $NF}'))" test "$(aba --version | awk '{print $NF}')" = "$("$NEW" --version | awk '{print $NF}')"
check "ABA records the update" wait_until 30 bash -c "sudo cat '$DATA/state.json' | jq -r '.update.lastResult // \"\"' | grep -q 'updated from'"
CFG=$(config)
for k in preset autoUpdate clipboardBait minerTrap phoneMinTier instantFreeze canaryEnabled updateChannel; do
  was=$(jq -c ".$k" <<<"$CFG_BEFORE"); now=$(jq -c ".$k" <<<"$CFG")
  [ "$was" = null ] && continue
  [ "$was" = "$now" ] && ok "setting $k is kept ($was)" || fail "setting $k was $was, is now $now"
done
check "the baits are all back" wait_until 90 bash -c "[ \$(sudo cat '$DATA/state.json' | jq '[.baits[]?.files[]?] | length') -ge $(wc -l <<<"$BAITS_BEFORE") ]"
LOST=$(comm -23 <(echo "$BAITS_BEFORE") <(baits))
[ -z "$LOST" ] && ok "no bait was lost or moved by the update" || fail "baits lost by the update: $LOST"
sudo aba doctor || fail "aba doctor"

# =====================================================================
say "Normal use"
BEFORE_IDS=$(alerts | jq -c '[.[].id]')
T0=$SECONDS
[ $HAS_CHROME = 1 ] && start_app chrome https://www.wikipedia.org/ https://github.com/
[ "$OS" = Darwin ] && start_app safari https://www.apple.com/
if [ $HAS_FF = 1 ]; then
  start_app firefox https://www.mozilla.org/
  wait_until 60 firefox_profile && ok "Firefox made its first profile" || fail "Firefox didn't start"
fi
[ "$OS" = Darwin ] && { open "$HOME/Documents"; open "$HOME/Desktop"; ok "Finder opened Documents and the Desktop"; }
rm -rf "$HOME/source/hello-world"
git clone --quiet https://github.com/octocat/Hello-World.git "$HOME/source/hello-world" || fail "git clone"
check "git clone finished" test -e "$HOME/source/hello-world/README"
# The browsers' first minutes (Firefox's import probe among them).
while [ $((SECONDS - T0)) -lt 100 ]; do sleep 5; done

say "Nothing was frozen and nothing was flagged"
NEW_ALERTS=$(alerts | jq -c --argjson before "$BEFORE_IDS" '[.[] | select(.id as $i | $before | index($i) | not)]')
jq -r '.[] | select(.tier == "info" and ((.actions // []) | length) == 0) | "   ..  noted (fine): \(.title) [\(.verdict.reasons | join("; "))]"' <<<"$NEW_ALERTS"
SEEN=$(jq -c '[.[] | select(.tier != "info" or ((.actions // []) | length) > 0)]' <<<"$NEW_ALERTS")
jq -c '.[] | {id, tier, status, title, image: .process.image, reasons: .verdict.reasons, actions: [.actions[]? | {action, ok}]}' <<<"$SEEN"
check "ABA holds nothing frozen" test "$(state | jq '[.frozen[]?] | length')" = 0
check "no warning or alert was raised" test "$(jq length <<<"$SEEN")" = 0
[ $HAS_CHROME = 1 ] && check "Chrome is still running" pgrep -f -i 'google-chrome|Google Chrome'
[ "$OS" = Darwin ] && check "Safari is still running" pgrep -x Safari
[ $HAS_FF = 1 ] && check "Firefox is still running" pgrep -f -i firefox
quit_apps
check "the service is still running" running
printf '\n\033[32mAll normal-use checks passed.\033[0m\n'
