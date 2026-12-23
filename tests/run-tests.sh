#!/usr/bin/env bash
# tests/run-tests.sh - every test of this repository with one command, on your own machines (no GitHub Actions).
#   bash tests/run-tests.sh                                          here; what this machine lacks is skipped, with the reason
#   bash tests/run-tests.sh --linux USER@HOST       from anywhere with an ssh key: copies this working tree to a temporary folder
#                                                    on that host, runs everything there, removes the folder, prints one table
#   --only NAME[,NAME]   some parts only      --list   the parts      --logs DIR   keep the full output there
# Defaults for these can be kept in tests/local.conf (git-ignored; see tests/local.conf.example).
# The tests that change a system run in throwaway containers (rootless podman, or docker), never on the host.
# Exit status: 0 nothing failed, 1 something failed. A skipped test is not a passed test: read the reasons.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
LINUX=""; PWSH=""; PSMODULES=""; ONLY=""; LOGS=""; RAW=0; LIST=0
# shellcheck disable=SC1091
[[ -f tests/local.conf ]] && . tests/local.conf
while (( $# )); do case $1 in
  --linux) LINUX=$2; shift 2 ;; --pwsh) PWSH=$2; shift 2 ;; --psmodules) PSMODULES=$2; shift 2 ;; --only) ONLY=$2; shift 2 ;; --logs) LOGS=$2; shift 2 ;;
  --here) LINUX=""; PWSH=""; shift ;; --raw) RAW=1; shift ;; --list) LIST=1; shift ;;
  *) sed -n '2,10p' "${BASH_SOURCE[0]}"; exit 2 ;; esac; done
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
: >"$T/results"; mkdir -p "$T/logs"

# ---------- the parts: name | where (linux) | what ----------
PARTS='
vendored-build|linux|builds offline from the vendored modules, for Linux, Windows and FreeBSD
gofmt|linux|Go format
go-test|linux|go vet for three systems, then every Go test (unit, golden, end-to-end on fake hosts, invariants)
generated-files|linux|schema/scenario.schema.json and docs/CHECKS.md are current
fuzz|linux|the scenario loader against 30 s of made-up input
parse-scripts|linux|every shell, Python and PowerShell script parses
shellcheck|linux|ShellCheck errors
pipeline-rounds|linux|made-up Windows, Linux and FreeBSD rounds through pve.ps1 and pvel.ps1: rows, toolkit version, overlay, deep audit, coverage, misses
pipeline-audit-tool|linux|lab/proxmox/tools/audit.py on made-up audits
pipeline-bf|linux|the bf command on a made-up controller: a whole round, every rule and ways around it, publishing, ssh, and the real pve.ps1 / pvel.ps1 behind it
pipeline-backup|linux|lab/proxmox/tools/backup/collect.sh on a made-up home folder: what is copied and what must not be
target-ubuntu2204|linux|every Linux check, then build, 0 points, fix script, full marks, penalty, in a systemd container
target-ubuntu2404|linux|the same on Ubuntu 24.04
target-debian12|linux|the same on Debian 12
target-debian13|linux|the same on Debian 13
target-mint21|linux|the same on Linux Mint 21.3
target-mint22|linux|the same on Linux Mint 22
real-windows|linux|bluefire.exe selftest and test/windows/e2e.ps1
real-freebsd|linux|bluefire selftest on FreeBSD
backup-windows|linux|backup.ps1: a backup, a restore, a failure
mutation|linux|how strong the tests are (tests/mutation)
'
if (( LIST )); then sed '/^$/d' <<<"$PARTS" | awk -F'|' '{printf "%-22s %-6s %s\n",$1,$2,$3}'; exit 0; fi
wanted() { [[ -z $ONLY || ",$ONLY," == *",$1,"* ]]; }
for p in ${ONLY//,/ }; do grep -q "^$p|" <<<"$PARTS" || { echo "no part named $p (--list shows them)" >&2; exit 2; }; done
sources() { if [[ $(git rev-parse --show-toplevel 2>/dev/null) -ef . ]]; then git ls-files -co --exclude-standard; else find . -type f -not -path './.git/*' | sed 's,^\./,,'; fi | sort; }

# ---------- running one part: 0 passed, 77 skipped (WHY), anything else failed ----------
WHY=""; N=""; SKIP=77
skip() { WHY=$*; return $SKIP; }
need() { local c; for c; do command -v "$c" >/dev/null || { skip "$c is not installed on $(hostname)"; return $SKIP; }; done; }
engine() { C=$(command -v podman || command -v docker) || { skip "no podman or docker on $(hostname)"; return $SKIP; }; "$C" info >/dev/null 2>&1 || { skip "$C does not work for $(id -un) on $(hostname)"; return $SKIP; }; }
count() { N=$1; }

export GOFLAGS=-mod=vendor CGO_ENABLED=0
p_vendored_build() { need go || return
  go mod verify || return 1; local o; for o in linux windows freebsd; do GOPROXY=off GOOS=$o GOARCH=amd64 go build -trimpath -o "$T/dist/$o/" ./cmd/... || return 1; done; }
p_gofmt() { need gofmt || return; local bad; bad=$(gofmt -l cmd internal scenarios tests); [[ -z $bad ]] || { echo "not formatted: $bad"; return 1; }; }
p_go_test() { need go || return; local o rc=0
  for o in linux windows freebsd; do GOOS=$o go vet ./... || rc=1; done
  go test -timeout 40m -v ./... >"$T/out" 2>&1 || rc=1
  grep -vE '^\s*(=== |--- PASS|PASS$)' "$T/out"
  count "$(grep -cE '^\s*--- PASS' "$T/out") ok, $(grep -cE '^\s*--- FAIL' "$T/out") failed, $(grep -cE '^\s*--- SKIP' "$T/out") skipped"
  awk '/^[ \t]*[A-Za-z_]+_test\.go:[0-9]+: /{why=$0; sub(/^[^:]*:[0-9]+: /,"",why)} /^[ \t]*--- SKIP/{print $3 ": " why}' "$T/out" | cut -c1-240 >"$T/inner"; return $rc; }
p_generated_files() { need go || return; local -; set -o pipefail   # line endings aside: a Windows checkout has other ones
  go run ./cmd/bluefire schema | tr -d '\r' >"$T/schema" && go run ./cmd/bluefire types --markdown | tr -d '\r' >"$T/checks" || return 1
  diff <(tr -d '\r' <schema/scenario.schema.json) "$T/schema" | head -n 20; diff <(tr -d '\r' <docs/CHECKS.md) "$T/checks" | head -n 20
  cmp -s <(tr -d '\r' <schema/scenario.schema.json) "$T/schema" && cmp -s <(tr -d '\r' <docs/CHECKS.md) "$T/checks" || { echo "run: make docs"; return 1; }; }
p_fuzz() { need go || return; go test ./internal/scenario -run '^$' -fuzz FuzzLoad -fuzztime 30s; }
p_parse_scripts() { need python3 pwsh || return
  local f bad=0 n=0; while IFS= read -r f; do n=$((n+1)); bash -n "$f" || bad=1; done < <(sources | grep -v '^vendor/' | grep '\.sh$')
  while IFS= read -r f; do n=$((n+1)); python3 -c 'import ast,sys; ast.parse(open(sys.argv[1],encoding="utf-8").read(),sys.argv[1])' "$f" || bad=1; done < <(sources | grep -v '^vendor/' | grep -E '\.py$|^lab/proxmox/bf$')
  sources | grep -E '\.(ps1|psd1)$' >"$T/ps"; n=$((n + $(wc -l <"$T/ps")))
  LIST_FILE="$T/ps" pwsh -NoProfile -Command '$b = 0; foreach ($f in Get-Content $env:LIST_FILE) { $e = $null; [void][Management.Automation.Language.Parser]::ParseFile((Resolve-Path $f), [ref]$null, [ref]$e); foreach ($x in $e) { "${f}:$($x.Extent.StartLineNumber): $($x.Message)"; $b = 1 } }; exit $b' || bad=1
  count "$n files"; return $bad; }
p_shellcheck() { need shellcheck || return; local -a s; mapfile -t s < <(sources | grep -v '^vendor/' | grep '\.sh$'); count "${#s[@]} files"
  printf '%s\0' "${s[@]}" | xargs -0 -P 2 -n 6 shellcheck -S error -e SC1087; }
p_pipeline_rounds() { need pwsh python3 git || return; pwsh -NoProfile -File lab/proxmox/tests/round-records.ps1 >"$T/out" 2>&1; local rc=$?; cat "$T/out"; count "$(tail -n 1 "$T/out")"; return $rc; }
p_pipeline_audit_tool() { need python3 || return; python3 lab/proxmox/tests/audit-tool.py >"$T/out" 2>&1; local rc=$?; cat "$T/out"; count "$(grep -oE '^Ran [0-9]+ tests' "$T/out" | tr -dc 0-9) tests"; return $rc; }
p_pipeline_bf() { need python3 git bash || return; python3 -W ignore lab/proxmox/tests/bf-command.py -v >"$T/out" 2>&1; local rc=$?; cat "$T/out"; count "$(grep -oE '^Ran [0-9]+ tests' "$T/out" | tr -dc 0-9) tests"
  sed -nE "s/^(.*) \.\.\. skipped '(.*)'$/\1: \2/p" "$T/out" >"$T/inner"; return $rc; }
p_pipeline_backup() { need git || return; bash lab/proxmox/tests/backup-collect.sh >"$T/out" 2>&1; local rc=$?; cat "$T/out"; count "$(tail -n 1 "$T/out")"; return $rc; }
target() { engine || return; need go || return   # base scenario critical-service
  [[ -x $T/bin/bluefire ]] || GOOS=linux GOARCH=amd64 go build -trimpath -o "$T/bin/" ./cmd/bluefire ./cmd/bluefire-engine || return 1
  [[ -x $T/bin/host.test ]] || GOOS=linux GOARCH=amd64 go test -c -o "$T/bin/host.test" ./internal/host || return 1
  BIN=$T/bin DOCKER=$C CRIT=$3 timeout 2400 sh test/docker/run.sh "docker.io/$1" "scenarios/$2.yaml" "test/fix/$2.sh" >"$T/out" 2>&1; local rc=$?; cat "$T/out"
  count "$(grep -oE '[0-9]+ passed, [0-9]+ failed, [0-9]+ skipped' "$T/out" | tail -n 1)"; sed -nE 's/^ *(skip|SKIP):? +(.*)$/\2/p' "$T/out" | cut -c1-200 >"$T/inner"; return $rc; }
p_target_ubuntu2204() { target library/ubuntu:22.04 ubuntu2204-easy ssh; }
p_target_ubuntu2404() { target library/ubuntu:24.04 ubuntu2404-medium apache2; }
p_target_debian12() { target library/debian:12 debian12-hard smbd; }
p_target_debian13() { target library/debian:13 debian12-hard smbd; }
p_target_mint21() { target linuxmintd/mint21.3-amd64 mint21-ssh-medium ssh; }
p_target_mint22() { target linuxmintd/mint22-amd64 mint22-ftp-hard vsftpd; }
p_real_windows() { skip "needs a disposable real Windows machine; every Windows practice image is a real build that must start at 0 points"; }
p_real_freebsd() { skip "needs a disposable real FreeBSD; every FreeBSD practice image is a real build that must start at 0 points"; }
p_backup_windows() { skip "runs on the Windows machine that keeps the backups: backup.ps1 -Status, and backup.ps1 -Restore <empty folder>"; }
p_mutation() { skip "a measurement that takes hours, not a pass/fail test: docs/TESTING.md says how to run it"; }

run_here() { # groups
  local name where what fn s rc r
  while IFS='|' read -r name where what; do
    [[ -n $name && " $1 " == *" $where "* ]] && wanted "$name" || continue
    WHY=""; N=""; : >"$T/inner"; : >"$T/all"; fn=p_${name//-/_}; s=$SECONDS
    (( RAW )) || printf '... %s\n' "$name" >&2
    "$fn" >"$T/logs/$name.log" 2>&1 </dev/null; rc=$?
    case $rc in 0) r=PASS ;; 77) r=SKIP ;; *) r=FAIL ;; esac
    printf 'RESULT\t%s\t%s\t%s\t%s\t%s\n' "$name" "$r" $((SECONDS - s)) "${N:--}" "${WHY:-$what}" >>"$T/results"
    sed "s/^/INNER\t$name\t/" "$T/inner" >>"$T/results"
  done <<<"$PARTS"
}
# Over there: unpack to a temporary folder, run, send the logs back, remove the folder. The loop watches the connection: when it is
# lost, everything the run started is stopped (each child by itself, since a nested timeout has its own process group).
# shellcheck disable=SC2016
REMOTE='d=$(mktemp -d "$HOME/.bf-tests.XXXXXX") && trap "rm -rf \"$d\"" EXIT && tar -xzf - -C "$d" && cd "$d" || exit 1
all() { local c; for c in $(pgrep -P "$1"); do all "$c"; echo "$c"; done; }
nice timeout 4h bash tests/run-tests.sh --here --raw --only "$list" --psmodules "$psm" --logs "$d/.logs" </dev/null >&2 & w=$!; p=$PPID
while kill -0 $w 2>/dev/null; do
  if [ "$(ps -o ppid= -p $$ | tr -d " ")" != "$p" ]; then kill $(all $w) $w 2>/dev/null; sleep 15; kill -9 $(all $w) $w 2>/dev/null; exit 1; fi
  sleep 2
done
tar -czf - -C "$d/.logs" .'
run_on() { # host, groups: the same script over there, its result lines and logs back; a lost connection stops it over there too
  local list rc; sources >"$T/files"
  list=$(wantedlist "$2"); [[ -n $list ]] || return 0
  printf '... on %s: %s\n' "$1" "$list" >&2
  mkdir -p "$T/back"
  tar -czf - -T "$T/files" | ssh -o BatchMode=yes "$1" "list='$list'; psm='$PSMODULES'; $REMOTE" >"$T/back.tgz"; rc=$?
  if tar -xzf "$T/back.tgz" -C "$T/back" 2>/dev/null && [[ -s $T/back/results ]]; then cat "$T/back/results" >>"$T/results"; mv "$T/back"/*.log "$T/logs/" 2>/dev/null; rm -rf "$T/back"
  else local p; for p in ${list//,/ }; do printf 'RESULT\t%s\tFAIL\t0\t-\tno answer from %s (exit %s)\n' "$p" "$1" "$rc" >>"$T/results"; done; fi
}
wantedlist() { local name where what o=""; while IFS='|' read -r name where what; do [[ -n $name && " $1 " == *" $where "* ]] && wanted "$name" && o+="${o:+,}$name"; done <<<"$PARTS"; printf '%s' "$o"; }

if [[ -z $LINUX && -z $PWSH ]]; then run_here "linux pwsh"
elif [[ -z $PWSH ]]; then run_on "$LINUX" "linux pwsh"
elif [[ -z $LINUX ]]; then run_here linux; run_on "$PWSH" pwsh
else run_on "$LINUX" linux; run_on "$PWSH" pwsh; fi
if [[ -n $LOGS ]]; then mkdir -p "$LOGS"; cp "$T/logs"/*.log "$LOGS/" 2>/dev/null; cp "$T/results" "$LOGS/results"; fi
if (( RAW )); then ! grep -qP '^RESULT\t[^\t]+\tFAIL' "$T/results"; exit; fi

# ---------- the table ----------
printf '\n%-22s %-5s %6s  %s\n' TEST RESULT TIME DETAILS; printf '%.0s-' {1..110}; echo
awk -F'\t' '$1=="RESULT" {n[$3]++; d=$6; if ($5!="-") d=$5 "; " d; printf "%-22s %-5s %5ss  %s\n", $2, $3, $4, d} END {printf "\n%d passed, %d failed, %d skipped\n", n["PASS"], n["FAIL"], n["SKIP"]}' "$T/results"
if grep -q '^INNER' "$T/results"; then echo; echo "Skipped inside a part (not proven here):"; awk -F'\t' '$1=="INNER" {print "  " $2 ": " $3}' "$T/results"; fi
if grep -qP '^RESULT\t[^\t]+\tFAIL' "$T/results"; then
  for p in $(awk -F'\t' '$1=="RESULT" && $3=="FAIL" {print $2}' "$T/results"); do printf '\n===== %s: what failed (end of its output)\n' "$p"; grep -vE '^(ok|== )' "$T/logs/$p.log" 2>/dev/null | tail -n 40; done
  exit 1
fi
