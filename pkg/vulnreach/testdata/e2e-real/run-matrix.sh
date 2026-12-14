#!/usr/bin/env bash
# Linux, from any working directory. Successful stdout contains only TSV results.
set -euo pipefail
if [[ $# != 0 && ( $# != 3 || $1 != --offline ) ]]; then
    echo "usage: run-matrix.sh [--offline SOURCE_ROOT PYTHON_PACKAGES]" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
work=$(cd "$work" && pwd)
trap 'rm -rf "$work"' EXIT
export GOWORK=off
unset VIRTUAL_ENV PYTHONHOME PYTHONPATH
for name in "${!SCANOSS_@}"; do
    if [[ $name == SCANOSS_REACH_TIMINGS && ${!name} == 1 ]]; then
        continue
    fi
    unset "$name"
done
if [[ $# != 0 ]]; then
    export GOPROXY=off GOTOOLCHAIN=local CARGO_NET_OFFLINE=true
fi
revision=$(git -C "$here" rev-parse --verify HEAD)
if [[ -v CMS_WORKER ]]; then
    [[ -f $CMS_WORKER && -x $CMS_WORKER ]] || { echo "Invalid CMS_WORKER" >&2; exit 2; }
    worker_hash=$(sha256sum < "$CMS_WORKER" | cut -d' ' -f1)
fi
cli=$work/scanoss-cli
(cd "$here/../../../.." && go build -mod=readonly -o "$cli" ./cmd/scanoss-cli)
cli_hash=$(sha256sum < "$cli" | cut -d' ' -f1)
{
    echo "revision=$revision mode=${1:-prepare}"
    echo "cli_sha256=$cli_hash"
    go version -m "$cli" | awk '$2 == "github.com/scanoss/reach" { print "reach=" $3; seen=1 } END{exit !seen}'
    if [[ -v CMS_WORKER ]]; then
        echo "worker_sha256=$worker_hash"
    fi
    echo 'Expectations include a known PyYAML over-report and a REXML unknown, not accuracy estimates.'
} >&2
python3 -I "$here/matrix.py" "$work" "$@"
