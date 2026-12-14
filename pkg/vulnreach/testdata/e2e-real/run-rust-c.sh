#!/usr/bin/env bash
# Offline source benchmark; see README.md for SOURCE_ROOT and Cargo preparation.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
sources=$(cd "${1:?usage: run-rust-c.sh SOURCE_ROOT [CLI]}" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cli=${2:-}
if [[ -z "$cli" ]]; then
    cli=$work/scanoss-cli
    (cd "$here/../../../.." && go build -o "$cli" ./cmd/scanoss-cli)
fi

# Check the actual copies analyzed, not just the input paths or scan-results metadata.
for suffix in reach unreach; do
    c=$work/c-$suffix
    rust=$work/rust-transitive-$suffix
    mkdir -p "$c/third_party/cjson" "$rust"
    cp -R "$here/projects/c-$suffix/src" "$c/"
    cp "$here/projects/c-reach/scan-results.json" "$c/"
    cp "$sources/c-src/cJSON-1.7.10"/cJSON.{c,h} "$c/third_party/cjson/"
    (cd "$c/third_party/cjson" && sha256sum --check --status <<'SUMS'
a2470214ebeeb3ba196b0d221b77357348603f769343e1ae5be06a6630fa7169  cJSON.c
f1a5e0b21e357eb3abc1de9b2c494410156fe4de323aadb7221fb45b413bcbdc  cJSON.h
SUMS
    ) || { echo "cJSON 1.7.10 source checksum mismatch" >&2; exit 1; }

    cp -R "$here/projects/rust-transitive-$suffix/src" "$rust/"
    cp "$here/projects/rust-transitive-reach"/Cargo.{toml,lock} "$rust/"
done

# Both variants use the exact same lock. Require a fully populated local registry.
export CARGO_NET_OFFLINE=true
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
cargo fetch --locked --offline --manifest-path "$work/rust-transitive-reach/Cargo.toml"
HOME="$work" python3 -B "$here/check-source.py" rust-c "$work" "$cli"
