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
python3 - "$here" "$cli" <<'PY'
from itertools import groupby
import json
from pathlib import Path
import subprocess
import sys

here, cli = map(Path, sys.argv[1:])
command = [cli.resolve(), "vulnerabilities", "reach", ".", "--offline",
           "--rules-dir", here / "ruby-csharp-cards", "--format", "json"]


def check(project, target, advisory, want, via=None):
    raw = subprocess.check_output(command, cwd=here / "projects" / project)
    report = json.loads(raw)
    verdicts = report["verdicts"] or []
    if want == "fixed" and verdicts:
        sys.exit(f"{project}: expected only not_affected_version, got a verdict")
    rows = [(v, v["verdict"]) for v in verdicts]
    rows.extend((v, "fixed") for v in report.get("not_affected_version") or [])
    got = [(v["purl"] + "@" + v["version"], v["advisory"], status, v.get("reason"))
           for v, status in rows]
    if got != [(target, advisory, want, None)]:
        sys.exit(f"{project}: expected {target} {advisory} {want}, got {got}")

    if want != "fixed":
        if verdicts[0]["direct"] is not (via is None):
            sys.exit(f"{project}: incorrect direct/transitive flag")
        graphs = sorted(g["purl"] + "@" + g["version"] for g in report["graphs"] if g["graph"])
        path = [via, target] if via else [target]
        if graphs != sorted(path):
            sys.exit(f"{project}: expected graphs for {path}, got {graphs}")
        chains = verdicts[0].get("call_chains") or []
        if want == "reachable":
            if not any([k for k, _ in groupby(f["component"] for f in c["frames"])] ==
                       ["pkg:generic/project", *path] for c in chains):
                sys.exit(f"{project}: no chain through {path}")
        elif chains:
            sys.exit(f"{project}: unexpected call chains")
    print(project, target, advisory, want, flush=True)


xml = "GHSA-4xqq-m2hx-25v8"
css = "GHSA-486f-rjc8-qp9w"
net = "GHSA-5crp-9r3c-p9vr"
check("ruby-direct-fixed", "pkg:gem/rexml@3.3.2", xml, "fixed")
check("ruby-direct-unreach-sec", "pkg:gem/rexml@3.2.5", xml, "unreachable")
# Known over-report, not a true positive. See README before changing this expectation.
check("ruby-direct-unreach", "pkg:gem/rexml@3.2.5", xml, "reachable")
check("ruby-direct-reach", "pkg:gem/rexml@3.2.5", xml, "reachable")
check("csharp-direct-fixed", "pkg:nuget/Newtonsoft.Json@13.0.3", net, "fixed")
for suffix, verdict in [("reach", "reachable"), ("unreach", "unreachable")]:
    check("ruby-transitive-" + suffix, "pkg:gem/loofah@2.18.0", css, verdict,
          "pkg:gem/rails-html-sanitizer@1.4.2")
    check("csharp-direct-" + suffix, "pkg:nuget/Newtonsoft.Json@12.0.3", net, verdict)
    check("csharp-transitive-" + suffix, "pkg:nuget/Newtonsoft.Json@12.0.3", net, verdict,
          "pkg:nuget/Benchmark.JsonBridge@1.0.0")
PY
