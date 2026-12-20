#!/bin/bash
# Linux hosted runner only. Privilege is used only for namespace creation and
# the private /run mount; no candidate code or dependency installer runs as root.
set -euo pipefail
umask 077
if [[ "${1:-}" == --inside ]]; then
  shift
  source_root="${1:?}"; venv="${2:?}"; wheelhouse="${3:?}"; scratch="${4:?}"; receipts="${5:?}"
  export HOME="$scratch/home" TMPDIR="$scratch/tmp" PYTHONDONTWRITEBYTECODE=1
  export PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 USBAY_ENV=test
  export PATH="$venv/bin:/usr/sbin:/usr/bin:/bin"
  cd "$source_root"
  python3 validation/rfc3161/validation_evidence.py isolation "$6" "$7" "$8" > "$receipts/isolation.json"
  python3 -m pip --isolated install --disable-pip-version-check --no-index --no-deps --only-binary=:all: \
    --find-links "$wheelhouse" --require-hashes -r requirements-ci.txt
  python3 -m pip --isolated check
  python3 validation/rfc3161/validation_evidence.py dependencies "$wheelhouse" > "$receipts/dependencies.json"
  components=0
  memory=0
  sh validation/rfc3161/run.sh "$receipts" "$scratch" || components=$?
  python3 validation/rfc3161/validate_native_memory.py --output "$receipts/memory" \
    > "$receipts/memory-result.json" || memory=$?
  printf '{"component_exit":%d,"sanitizer_exit":%d}\n' "$components" "$memory" > "$receipts/exit-status.json"
  test "$components" -eq 0 && test "$memory" -eq 0
  exit
fi
source_root="${1:?projected source required}"
venv="${2:?validation venv required}"
wheelhouse="${3:?hash-locked wheels required}"
scratch="${4:?private scratch directory required}"
receipts="${5:?receipt directory required}"
uid=$(/usr/bin/id -u)
gid=$(/usr/bin/id -g)
test "$uid" -ne 0
for path in "$source_root" "$venv" "$wheelhouse" "$scratch" "$receipts"; do
  test -d "$path"
  test "$(/usr/bin/realpath "$path")" = "$path"
done
mkdir -m 700 "$scratch/home" "$scratch/tmp"
host_net=$(/usr/bin/readlink /proc/self/ns/net)
host_pid=$(/usr/bin/readlink /proc/self/ns/pid)
host_mnt=$(/usr/bin/readlink /proc/self/ns/mnt)
/usr/bin/timeout --kill-after=10s 660s /usr/bin/sudo -n -- /usr/bin/unshare \
  --net --pid --mount --mount-proc --propagation private --fork --kill-child=SIGKILL \
  /bin/sh -eu -c '
    /usr/bin/mount -t tmpfs -o mode=0755,nosuid,nodev,noexec tmpfs /run
    uid=$1; gid=$2; shift 2
    exec /usr/bin/setpriv --reuid="$uid" --regid="$gid" --clear-groups \
      --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs \
      /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/bin LC_ALL=C \
      /bin/bash "$1/validation/rfc3161/isolated_validate.sh" --inside "$@"
  ' usbay-native "$uid" "$gid" "$source_root" "$venv" "$wheelhouse" "$scratch" \
  "$receipts" "$host_net" "$host_pid" "$host_mnt"
