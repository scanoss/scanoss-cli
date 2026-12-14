#!/usr/bin/env bash
# Replay freshly mined fragments; all inputs, including the worker, must be local.
set -euo pipefail
if [[ $# -lt 2 || $# -gt 3 || ! -d $1 || ! -f $2 || ! -x $2 ]]; then
    echo "usage: run-cms.sh SOURCE_ROOT CMS_WORKER [FIXTURE_ROOT]" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
sources=$(cd "$1" && pwd)
worker=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$here" && GOWORK=off GOPROXY=off go build -mod=readonly -o "$work/replay" ./cms-replay)
"$work/replay" "${3:-$here}" "$sources" "$worker" "$work"
