#!/bin/sh
# Runs the Bluefire real-host harness inside a disposable systemd container.
#
#   test/docker/run.sh <base-image> [scenario.yaml fix-script.sh]
#
# 1. bluefire selftest: inject → check → fix/break → check → revert for every module
# 2. (if a scenario and fix script are given) end to end: build → score clean (0)
#    → run the fix script → full marks → stop a critical service → penalty
#
# The container is NOT privileged: /proc/sys stays read-only, so nothing here
# can change the kernel settings of the machine running the tests.
set -eu
BASE=${1:?usage: run.sh <base-image> [scenario fix-script]}
SCN=${2:-}; FIX=${3:-}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DOCKER=${DOCKER:-docker}
TAG=bluefire-test:$(echo "$BASE" | tr -c 'a-zA-Z0-9.\n' '-')
NAME=bf-$(echo "$BASE" | tr -c 'a-zA-Z0-9\n' '-')-$$
BIN=${BIN:-$ROOT/bin}

$DOCKER build -q --build-arg BASE="$BASE" -t "$TAG" "$ROOT/test/docker" >/dev/null
PODMAN=; case $DOCKER in *podman*) PODMAN=--systemd=always ;; esac   # podman prepares a container for systemd only when it knows the command
$DOCKER run -d --name "$NAME" $PODMAN --cgroupns=private --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
  --cap-add SYS_ADMIN --cap-add NET_ADMIN --security-opt apparmor=unconfined "$TAG" >/dev/null
trap '$DOCKER rm -f "$NAME" >/dev/null 2>&1' EXIT
trap 'exit 143' HUP INT TERM   # a shell killed by a signal skips the EXIT trap otherwise
X="$DOCKER exec $NAME"
i=0; until $X systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do
  i=$((i+1)); [ $i -gt 60 ] && { echo "systemd did not come up in $BASE"; exit 1; }; sleep 1
done
$X mkdir -p /root/build
$DOCKER cp "$BIN/bluefire" "$NAME:/root/build/bluefire"
$DOCKER cp "$BIN/bluefire-engine" "$NAME:/root/build/bluefire-engine"

echo "=== $BASE: selftest"
$X /root/build/bluefire selftest ${ONLY:+--only "$ONLY"}

if [ -x "$BIN/host.test" ]; then   # tests/run-tests.sh builds it
  echo "=== $BASE: a service with only an init script"
  $DOCKER cp "$BIN/host.test" "$NAME:/root/build/host.test"
  $X env BLUEFIRE_SYSTEMD_TEST=1 /root/build/host.test -test.run InitScriptService -test.v
  $X rm -f /root/build/host.test   # the end-to-end part below checks that nothing is left in there
fi

[ -n "$SCN" ] || exit 0
echo "=== $BASE: end to end with $(basename "$SCN")"
$DOCKER cp "$SCN" "$NAME:/root/build/scenario.yaml"
$X mkdir -p /root/fix
$DOCKER cp "$(dirname "$FIX")/lib.sh" "$NAME:/root/fix/lib.sh"
$DOCKER cp "$FIX" "$NAME:/root/fix/fix.sh"
MAX=$("$BIN/bluefire" validate "$SCN" ${SEED:+--seed "$SEED"} | sed -n 's/.*maximum score \([0-9]*\).*/\1/p')
$X /root/build/bluefire build /root/build/scenario.yaml --apply --debug-pass coach ${SEED:+--seed "$SEED"} > /tmp/bf-build-$$.log 2>&1 || { tail -15 /tmp/bf-build-$$.log; echo "FAIL: build"; exit 1; }
[ -z "$($X ls /root/build)" ] || { echo "FAIL: build tools left on the image"; exit 1; }
score() { $X /opt/bluefire/bluefire-engine once | sed 's/ points.*//'; }
expect() { got=$(score); [ "$got" = "$2" ] || { echo "FAIL: $1: score $got, want $2"; $X /opt/bluefire/bluefire-engine debug coach | sed 's/<[^>]*>/ /g' | grep -E ' fail ' | head -40; exit 1; }; echo "ok: $1 = $got"; }
sleep 2
expect "clean image" 0
LEAK=$($X grep -rIl -e 'user\.unauthorized' -e 'ssh\.setting' -e 'forensics\.' /etc /opt /var/lib /var/log /home /root /tmp 2>/dev/null || true)
[ -z "$LEAK" ] || { echo "FAIL: plaintext answers on the image: $LEAK"; exit 1; }
echo "ok: no plaintext check definitions on the image"
$X sh /root/fix/fix.sh >/dev/null 2>&1 || true
expect "after fix script" "$MAX"
CRIT=${CRIT:-ssh}
$X systemctl stop "$CRIT.socket" 2>/dev/null || true
$X systemctl stop "$CRIT"
got=$(score); [ "$got" -lt "$MAX" ] || { echo "FAIL: stopping $CRIT cost nothing"; exit 1; }
echo "ok: stopping $CRIT → $got (penalty applied)"
