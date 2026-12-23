#!/usr/bin/env bash
# Runs on a controller VM (backup.ps1 sends it over ssh) and writes one .tar.gz to stdout: scores, round log, task notes, round
# folders, blind scenarios and the git work that exists only here. Changes nothing outside its own temp folder.
#   ssh <controller> 'nice -n 19 bash -s' < collect.sh > host.tar.gz        (by hand, on any system)
# It reads only what is named below, never a credential store (~/.config, ~/.ssh, ~/.claude, ~/.grok, .git-credentials, *.env),
# and leaves out any copied file that contains text shaped like a key or token.
set -uo pipefail
export LC_ALL=C GIT_OPTIONAL_LOCKS=0
H=${BF_HOME:-$HOME}; P=$H/bluefire/lab/proxmox; D=$H/bf-round
umask 077
T=$(mktemp -d "${TMPDIR:-/tmp}/bf-backup.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
S=$T/out; mkdir -p "$S/git"
note() { echo "$*" >> "$S/NOTES.txt"; }          # shown by backup.ps1 as a warning
info() { echo "$*" >> "$S/INFO.txt"; }

# ---------- files ----------
if [ -f "$P/results.ndjson" ]; then
  for _ in 1 2 3 4 5; do cp -p "$P/results.ndjson" "$S/"; [ -z "$(tail -c1 "$S/results.ndjson")" ] && break; sleep 1; done   # not in the middle of a line
else note 'no results.ndjson on this host'; fi
if [ -f "$H/bluefire-round-log.md" ]; then cp -p "$H/bluefire-round-log.md" "$S/"; else note 'no bluefire-round-log.md on this host'; fi
for f in "$H"/TASK-*.md "$P/held-out.txt"; do [ -f "$f" ] && cp -p "$f" "$S/"; done
if [ -d "$P/rounds" ]; then cp -rP --preserve=timestamps "$P/rounds" "$S/rounds" 2>/dev/null || note 'some round files could not be copied'; else note 'no rounds folder on this host'; fi
if [ -d "$D/scenarios" ]; then cp -rP --preserve=timestamps "$D/scenarios" "$S/scenarios" || note 'some blind scenarios could not be copied'; else note 'no blind scenarios on this host'; fi
[ -x "$D/dist/linux/bluefire" ] && timeout 30 "$D/dist/linux/bluefire" types --markdown > "$S/types.md" 2>/dev/null   # check types of the engine the rounds use, for misses.py
find "$S" -type l -delete

# ---------- git: every branch, tag and stash of each repo, plus what is not committed ----------
secretname='(^|/)(\.env.*|[^/]*\.env|[^/]*(token|secret|credential|passphrase|bf-push)[^/]*|id_[^/]*|[^/]*\.(pem|key|pfx|p12|crt)|pve\.json[^/]*|practice-vms[^/]*|vms\.json|cp-config\.psd1|config\.conf)$|(^|/)(coach-keys|installers|dist|vms|node_modules|\.claude|\.config|\.ssh|\.grok)/'
shape='-----BEGIN [A-Z ]*PRIVATE KEY-----|gh[opsu]_[A-Za-z0-9]{30}|github_pat_[A-Za-z0-9_]{40}|sk-ant-[A-Za-z0-9_-]{20}|xai-[A-Za-z0-9]{40}|PVEAPIToken=[^ ]+=[0-9a-f]{8}-[0-9a-f]{4}|PVE_TOKEN_SECRET["'"'"']?[[:space:]]*[=:][[:space:]]*["'"'"']?[0-9a-f]{8}-[0-9a-f]{4}'
declare -A seen
for g in "$H"/*/.git; do
  r=${g%/.git}; n=${r##*/}
  case $n in bf-watchdog|bf-pipefix) continue ;; esac      # the admin session's own folders
  common=$(git -C "$r" rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || { note "git: cannot read $n"; continue; }
  if [ -z "${seen[$common]:-}" ]; then
    seen[$common]=1; b=$(basename "$(dirname "$common")")   # worktrees share one repo: its bundle has the repo's name
    if git -C "$r" log -p --all --not --remotes 2>/dev/null | grep -aE -e "$shape" >/dev/null; then note "git: no bundle of $b, an unpushed commit holds something shaped like a key or token"
    else git -C "$r" bundle create "$S/git/$b.bundle" --all >/dev/null 2>"$T/err" || { rm -f "$S/git/$b.bundle"; note "git: bundle of $b failed: $(tail -n1 "$T/err")"; }; fi
    info "git $b: $(git -C "$r" rev-list --count --all --not --remotes 2>/dev/null) unpushed commit(s)"
  fi
  # a worktree on a commit that no branch holds is not in --all
  if [ -z "$(git -C "$r" for-each-ref --contains HEAD --format=x 2>/dev/null | head -n1)" ]; then
    if git -C "$r" log -p HEAD --not --remotes 2>/dev/null | grep -aE -e "$shape" >/dev/null; then note "git: no bundle of $n's detached commit, it holds something shaped like a key or token"
    else git -C "$r" bundle create "$S/git/$n.detached.bundle" HEAD >/dev/null 2>&1 || { rm -f "$S/git/$n.detached.bundle"; note "git: bundle of $n's detached commit failed"; }; fi
  fi
  echo "$n $(git -C "$r" rev-parse HEAD) $(git -C "$r" branch --show-current)" >> "$S/git/heads.txt"
  # not committed yet: changes to tracked files as a patch (never of a file with a secret's name), new files as they are
  mapfile -d '' -t ch < <(git -C "$r" diff HEAD --name-only -z 2>/dev/null); keep=()
  for f in "${ch[@]}"; do [[ $f =~ $secretname ]] || keep+=(":(literal,top)$f"); done
  [ ${#keep[@]} -gt 0 ] && git -C "$r" diff HEAD --binary -- "${keep[@]}" > "$S/git/$n.uncommitted.patch" 2>/dev/null
  while IFS= read -r -d '' f; do
    [[ $f =~ $secretname ]] && continue
    [ -f "$r/$f" ] && [ ! -L "$r/$f" ] && [ "$(stat -c %s "$r/$f")" -le 1048576 ] || continue
    mkdir -p "$S/git/$n.untracked/$(dirname "$f")" && cp -p "$r/$f" "$S/git/$n.untracked/$f"
  done < <(git -C "$r" ls-files -o --exclude-standard -z 2>/dev/null)
done

# ---------- nothing shaped like a key or token leaves this host ----------
while IFS= read -r -d '' f; do note "left out, it holds something shaped like a key or token: ${f#"$S"/}"; rm -f -- "$f"; done < <(grep -rlaZE -e "$shape" -- "$S" 2>/dev/null)

# ---------- pack ----------
info "host time $(date -u +%Y-%m-%dT%H:%M:%SZ)"
(cd "$S" && find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum > "$T/m" && mv "$T/m" MANIFEST.sha256 && tar -czf - .)
