#!/usr/bin/env bash
# Validates the CycloneDX the CLI writes against the CycloneDX 1.7 schema, offline, from the
# invented data under testdata/cyclonedx and pkg/aiusage/testdata.
# Usage: scripts/validate-cyclonedx.sh <scanoss-cli binary> <cyclonedx-cli binary>
set -euo pipefail

cli=${1:?usage: $0 <scanoss-cli> <cyclonedx-cli>}
cdx=${2:?usage: $0 <scanoss-cli> <cyclonedx-cli>}
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

# Converted from raw documents: every component, license, vulnerability and dependency shape, and
# every AI finding kind and MCP verdict.
"$cli" sbom "$root/testdata/cyclonedx/inventory.raw.json" --format cyclonedx -o "$out/inventory.cdx.json"
"$cli" sbom "$root/testdata/cyclonedx/ai-usage.raw.json" --format cyclonedx -o "$out/ai-usage.cdx.json"

# Written by ai-usage itself, with the invented test rule and no download.
for project in project webapp; do
  "$cli" ai-usage "$root/pkg/aiusage/testdata/$project" --rules-dir "$root/pkg/aiusage/testdata/rules" \
    --no-remote-rules --languages python -f cyclonedx -o "$out/ai-usage-$project.cdx.json"
done

status=0
for bom in "$out"/*.cdx.json; do
  if "$cdx" validate --input-file "$bom" --input-format json --input-version v1_7 --fail-on-errors; then
    echo "ok   $(basename "$bom")"
  else
    echo "FAIL $(basename "$bom")"
    status=1
  fi
done
exit $status
