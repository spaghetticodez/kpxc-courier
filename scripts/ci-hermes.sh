#!/usr/bin/env bash
# Run from the plugin root. Both arguments must be prepared before entering the sandbox.
set -euo pipefail
core=$(realpath -e "${1:?Hermes checkout required}")
venv=$(realpath -e "${2:?test venv required}")
test -f "$core/agent/secret_sources/base.py"
test -x "$venv/bin/python"

# setup-python uses a standalone prefix under /opt, unlike the system Python in /usr.
base=$(dirname "$(dirname "$(realpath -e "$venv/bin/python")")")
mounts=()
if [[ $base != /usr ]]; then
    [[ $base == /opt/* ]] || { echo 'Expected system Python or setup-python under /opt' >&2; exit 1; }
    mounts+=(--ro-bind "$base" "$base")
fi

# No inherited runner variables, desktop buses, real /run/user sockets or writable checkouts.
# Mount only test inputs from this repository, never the developer's .git or .hermes directories.
sandbox=$(command -v bwrap)
exec env -i PATH=/usr/bin:/bin LANG=C.UTF-8 TZ=UTC "$sandbox" \
    --unshare-all --die-with-parent --new-session --ro-bind /usr /usr \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --ro-bind /etc/passwd /etc/passwd --ro-bind /etc/group /etc/group \
    --proc /proc --dev /dev --tmpfs /run --dir /run/user --tmpfs /tmp --dir /var/tmp \
    "${mounts[@]}" --ro-bind "$venv" /venv --ro-bind "$core" /core \
    --ro-bind "$PWD/kpxc-courier" /plugin/kpxc-courier --ro-bind "$PWD/tests" /plugin/tests \
    --ro-bind "$PWD/scripts" /plugin/scripts --ro-bind "$PWD/LICENSE" /plugin/LICENSE \
    --ro-bind "$PWD/pyproject.toml" /plugin/pyproject.toml --chdir /plugin \
    --setenv LD_LIBRARY_PATH "$base/lib" --setenv PATH /venv/bin:/usr/bin:/bin \
    --setenv HOME /tmp/home --setenv HERMES_HOME /tmp/hermes --setenv HERMES_RUNTIME_DIR /tmp/hr \
    --setenv XDG_RUNTIME_DIR /tmp/run --setenv XDG_CONFIG_HOME /tmp/config --setenv XDG_DATA_HOME /tmp/data \
    --setenv XDG_CACHE_HOME /tmp/cache --setenv XDG_STATE_HOME /tmp/state --setenv TMPDIR /tmp/tmp \
    --setenv PYTHONDONTWRITEBYTECODE 1 --setenv PYTHONPATH /core -- /bin/bash -eu -c '
        mkdir -m 700 /tmp/{home,hermes,hr,run,config,data,cache,state,tmp}
        python -IB scripts/hermes_drift_check.py --hermes-source /core
        python -B -m pytest -c /dev/null --rootdir . -p no:cacheprovider -q -rfEsx --tb=short \
            --junitxml=/tmp/report.xml tests
        # Parse only the report just generated in this private tmpfs, inside the sandbox.
        # importorskip is intentional in the helper job, never in integration.
        python -IB -c "
import xml.etree.ElementTree as ET
report = ET.parse(\"/tmp/report.xml\")
for skip in report.iter(\"skipped\"):
    if skip.get(\"type\") != \"pytest.xfail\":
        raise SystemExit(\"Unexpected skip in Hermes integration suite\")
"
    '
