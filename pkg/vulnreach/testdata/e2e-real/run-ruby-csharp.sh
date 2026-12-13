#!/usr/bin/env bash
# Offline source benchmark; see README.md for SOURCE_ROOT layout.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
sources=$(cd "${1:?usage: run-ruby-csharp.sh SOURCE_ROOT [CLI]}" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cli=${2:-}
if [[ -z "$cli" ]]; then
    cli=$work/scanoss-cli
    (cd "$here/../../../.." && go build -o "$cli" ./cmd/scanoss-cli)
fi

# Do not silently use the developer's locally installed gems or CLI settings.
export HOME="$work" GEM_HOME="$sources/gems" GEM_PATH=""
export NUGET_SOURCES="$here/nuget-sources:$sources/nuget-sources"
python3 "$here/check-source.py" ruby-csharp "$here/projects" "$cli"
