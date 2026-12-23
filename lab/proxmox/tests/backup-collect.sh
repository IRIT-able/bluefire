#!/usr/bin/env bash
# Runs tools/backup/collect.sh on a made-up home folder and checks what is in the archive, above all what is not.
#   bash lab/proxmox/tests/backup-collect.sh        (Linux; needs git and tar; no network)
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail=0; n=0
check() { n=$((n + 1)); if [ "$2" = "$3" ]; then echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1"; echo "       got:  $2"; echo "       want: $3"; fi; }
H=$T/home; P=$H/bluefire/lab/proxmox; g() { git -c user.name=t -c user.email=t@t "$@"; }
mkdir -p "$P/rounds/bf-a-1" "$P/vms" "$H/bf-round/scenarios" "$H/bf-round/coach-keys" "$H/.config/bluefire" "$H/.ssh" "$H/bf-watchdog"
printf '{"a":1}\n' > "$P/results.ndjson"; echo made-up > "$P/rounds/bf-a-1/readme.txt"; echo s > "$H/bf-round/scenarios/x.yaml"; echo log > "$H/bluefire-round-log.md"; echo t > "$H/TASK-1.md"
echo held > "$P/held-out.txt"
for f in "$H/.config/bluefire/pve.env" "$H/.ssh/id_rsa" "$P/vms/bf-a.json" "$P/pve.json" "$H/bf-round/coach-keys/k.html" "$H/.git-credentials"; do echo PLANTED > "$f"; done
# shaped like a token, but made up
fake="ghp_$(printf 'A%.0s' {1..36})"; echo "$fake" > "$P/rounds/bf-a-1/audit.txt"
(cd "$H/bluefire" && g init -q -b main && printf 'lab/\n' > .gitignore && echo 1 > a.txt && g add -A && g commit -qm one && g branch other
  echo 2 > a.txt; echo new > new.txt; echo PLANTED > my.env; echo PLANTED > practice-vms.json; mkdir -p installers; echo PLANTED > installers/i.exe
  g worktree add -q --detach "$H/wt" && cd "$H/wt" && echo 3 > a.txt && g commit -qam detached)
(mkdir "$H/leaky" && cd "$H/leaky" && g init -q -b main && echo "$fake" > t && g add -A && g commit -qm leak)
BF_HOME=$H bash "$here/../tools/backup/collect.sh" > "$T/a.tgz"; check 'exit status' $? 0
mkdir "$T/x"; tar -xzf "$T/a.tgz" -C "$T/x"; cd "$T/x" || exit 1
check 'the files are there' "$(ls TASK-1.md bluefire-round-log.md held-out.txt results.ndjson rounds/bf-a-1/readme.txt scenarios/x.yaml | wc -l)" 6
check 'every file matches the manifest' "$(sha256sum -c --quiet MANIFEST.sha256 >/dev/null 2>&1; echo $?)" 0
check 'no secret file, whatever it is called' "$(grep -rl PLANTED . | wc -l)" 0
check 'a file with a token in it stays behind, and it says so' "$([ -e rounds/bf-a-1/audit.txt ] && echo copied) $(grep -c 'left out.*audit.txt' NOTES.txt)" ' 1'
check 'a repo with a token in an unpushed commit stays behind, and it says so' "$([ -e git/leaky.bundle ] && echo copied) $(grep -c 'no bundle of leaky' NOTES.txt)" ' 1'
check 'the bundle holds both branches' "$(git bundle list-heads git/bluefire.bundle | grep -c refs/heads/)" 2
git init -q "$T/r"; check 'a detached worktree commit can be restored' "$(git -C "$T/r" fetch -q "$PWD/git/wt.detached.bundle" HEAD && git -C "$T/r" show FETCH_HEAD:a.txt)" 3
check 'uncommitted work: patch and new file' "$(grep -c '^+2' git/bluefire.uncommitted.patch) $(cat git/bluefire.untracked/new.txt)" '1 new'
echo "$n checks, $fail failed"; exit $((fail > 0))
