#!/usr/bin/env bash
# Install the baselines into a scratch area, then run the bench. One command reproduces
# bench/numbers.json from a clean checkout:   bash bench/run.sh
# Extra arguments go to bench.bench (e.g. --only ID ... --workers 2).
# hangproof itself needs nothing installed; only the baselines do, and they stay in bench/_work.
set -euo pipefail
cd "$(dirname "$0")/.."

REGEXPLOIT_VERSION=1.0.0
RECHECK_VERSION=4.6.2
WORK=bench/_work

# --target keeps regexploit out of the system Python; Debian's pip still wants the override flag.
python3 -m pip install --quiet --disable-pip-version-check --break-system-packages --upgrade \
    --target "$WORK/python" "regexploit==$REGEXPLOIT_VERSION"
npm install --silent --no-save --prefix "$WORK" "recheck@$RECHECK_VERSION" >/dev/null

PYTHONPATH="$WORK/python" python3 -m bench.bench "$@"
