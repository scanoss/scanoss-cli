#!/usr/bin/env bash
# End-to-end run of `scanoss-cli vulnerabilities reach` on small projects with real, vulnerable
# dependencies (README.md). Downloads the dependencies (Go modules, PyPI wheels, Maven sources jars,
# npm packages),
# so it is not part of `go test`. Usage: run.sh [path/to/scanoss-cli]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cli=${1:-}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [ -z "$cli" ]; then
	cli=$work/scanoss-cli
	(cd "$here/../../../.." && go build -o "$cli" ./cmd/scanoss-cli)
fi

for p in go-reach go-unreach go-dead go-jwt5 go-jwt5-chained; do (cd "$here/projects/$p" && GOTOOLCHAIN=local go mod download); done
python3 -m venv "$work/venv"
"$work/venv/bin/pip" install -q -r "$here/projects/py-reach/requirements.txt"
for p in java-reach java-unreach; do (cd "$here/projects/$p" && mvn -q -B dependency:sources >/dev/null); done
for p in npm-transitive-reach npm-transitive-unreach; do (cd "$here/projects/$p" && npm ci --ignore-scripts --no-audit --no-fund -s); done

got=$work/got.txt
for p in go-reach go-unreach go-dead go-jwt5 go-jwt5-chained py-reach py-unreach java-reach java-unreach \
	npm-transitive-reach npm-transitive-unreach; do
	extra=()
	[[ $p == py-* ]] && extra=(--python-packages "$work/venv")
	(cd "$here/projects/$p" && "$cli" vulnerabilities reach . --rules-dir "$here/cards" "${extra[@]}") |
		awk -v p="$p" '$1 ~ /^(golang|pypi|maven|npm)\// {print p, $1, $2, $3, $4}' >>"$got"
done
if diff -u "$here/expected.txt" "$got"; then
	echo "e2e-real: all $(wc -l <"$got") verdicts as expected"
else
	echo "e2e-real: verdicts differ from expected.txt" >&2
	exit 1
fi
