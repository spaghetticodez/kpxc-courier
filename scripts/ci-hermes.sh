#!/usr/bin/env bash
# Linux x86_64. Run from the plugin root, with a clean stock Hermes export.
set -euo pipefail
core=$(realpath -e "${1:?Hermes checkout required}")
wheels=$(realpath -e "${2:?wheel directory required}")
test -f "$core/agent/secret_sources/base.py"
test -d "$wheels"
test "$(id -u)" != 0

# Official python:3.14.10-slim-bookworm, linux/amd64. No runner environment, credentials,
# desktop buses, writable checkouts or host /run/user. Only synthetic tests run in this container.
image=docker.io/library/python@sha256:59f6892d5620527923071f2ae8c374f90a9208728b70ff6e72e80d75ae2dc8ff
inputs=()
for path in kpxc-courier tests scripts LICENSE pyproject.toml .github/hermes-test-requirements.txt; do
    inputs+=(--mount "type=bind,src=$PWD/$path,dst=/plugin/$path,readonly")
done
exec docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --user "$(id -u):$(id -g)" --pids-limit 256 --tmpfs /tmp:rw,nosuid,nodev,exec,size=512m,mode=1777 \
    --tmpfs "/run/user:rw,nosuid,nodev,noexec,uid=$(id -u),mode=0700" \
    --mount "type=bind,src=$core,dst=/core,readonly" --mount "type=bind,src=$wheels,dst=/wheels,readonly" \
    "${inputs[@]}" --workdir /plugin --env HOME=/tmp/home --env HERMES_HOME=/tmp/hermes \
    --env HERMES_RUNTIME_DIR=/tmp/hr --env XDG_RUNTIME_DIR=/tmp/run --env XDG_CONFIG_HOME=/tmp/config \
    --env XDG_DATA_HOME=/tmp/data --env XDG_CACHE_HOME=/tmp/cache --env XDG_STATE_HOME=/tmp/state \
    --env TMPDIR=/tmp/tmp --env PYTHONDONTWRITEBYTECODE=1 --env TZ=UTC "$image" /bin/bash -eu -c '
        mkdir -m 700 /tmp/{home,hermes,hr,run,config,data,cache,state,tmp}
        python -I -m venv /tmp/venv
        export PATH=/tmp/venv/bin:$PATH
        python -I -m pip --isolated install --no-index --find-links=/wheels --only-binary=:all: --require-hashes \
            -r kpxc-courier/helper/requirements.txt -r .github/hermes-test-requirements.txt
        python -I -m pip check
        python -IB scripts/hermes_drift_check.py --hermes-source /core
        PYTHONPATH=/core python -B -m pytest -c /dev/null --rootdir . -p no:cacheprovider -q -rfEsx --tb=short \
            --junitxml=/tmp/report.xml tests
        # Read only the report just generated in this private tmpfs, inside the sandbox.
        python -IB -c "
import xml.etree.ElementTree as ET
report = ET.parse(\"/tmp/report.xml\")
for skip in report.iter(\"skipped\"):
    if skip.get(\"type\") != \"pytest.xfail\":
        raise SystemExit(\"Unexpected skip in Hermes integration suite\")
"
    '
