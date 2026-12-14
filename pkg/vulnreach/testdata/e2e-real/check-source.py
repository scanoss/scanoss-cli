"""Exact, offline source regression checks called by the two suite scripts."""
from itertools import groupby
import json
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
suite = sys.argv[1]
projects, cli = map(Path, sys.argv[2:])
command = [cli.resolve(), "vulnerabilities", "reach", ".", "--offline",
           "--rules-dir", here / (suite + "-cards"), "--format", "json"]


def check(project, target, advisory, want, reason=None, via=(), extra_graphs=(), flags=()):
    raw = subprocess.check_output([*command, *flags], cwd=projects / project)
    report = json.loads(raw)
    verdicts = report["verdicts"] or []
    if want == "fixed" and verdicts:
        sys.exit(f"{project}: expected only not_affected_version, got a verdict")
    rows = [(v, v["verdict"]) for v in verdicts]
    rows.extend((v, "fixed") for v in report.get("not_affected_version") or [])
    got = [(v["purl"] + "@" + v["version"], v["advisory"], status, v.get("reason"))
           for v, status in rows]
    if got != [(target, advisory, want, reason)]:
        sys.exit(f"{project}: expected {target} {advisory} {want} {reason}, got {got}")

    if want != "fixed":
        expect_direct = not via
        if verdicts[0]["direct"] is not expect_direct:
            sys.exit(f"{project}: incorrect direct/transitive flag")
        if any(g["graph"] is not True for g in report["graphs"]):
            sys.exit(f"{project}: missing dependency graph")
        graphs = sorted(g["purl"] + "@" + g["version"] for g in report["graphs"])
        path = [*via, target]
        expected = sorted([*path, *extra_graphs])
        if graphs != expected:
            sys.exit(f"{project}: expected graphs for {expected}, got {graphs}")
        chains = verdicts[0].get("call_chains") or []
        if want == "reachable":
            if not any([k for k, _ in groupby(f["component"] for f in c["frames"])] ==
                       ["pkg:generic/project", *path] for c in chains):
                sys.exit(f"{project}: no chain through {path}")
        elif chains:
            sys.exit(f"{project}: unexpected call chains")
    print(project, target, advisory, want, reason or "-", flush=True)


if suite == "ruby-csharp":
    xml = "GHSA-4xqq-m2hx-25v8"
    css = "GHSA-m3x9-938q-5767"
    net = "GHSA-5crp-9r3c-p9vr"
    check("ruby-direct-fixed", "pkg:gem/rexml@3.3.2", xml, "fixed")
    check("ruby-direct-unreach-sec", "pkg:gem/rexml@3.2.5", xml, "unreachable")
    # Not a true positive: the ideal is unreachable. See README before changing this expectation.
    check("ruby-direct-unreach", "pkg:gem/rexml@3.2.5", xml, "unknown", "ambiguous_dispatch")
    check("ruby-direct-reach", "pkg:gem/rexml@3.2.5", xml, "reachable")
    check("csharp-direct-fixed", "pkg:nuget/Newtonsoft.Json@13.0.3", net, "fixed")
    for suffix, verdict in [("reach", "reachable"), ("unreach", "unreachable")]:
        check("ruby-transitive-" + suffix, "pkg:gem/loofah@2.18.0", css, verdict,
              via=["pkg:gem/rails-html-sanitizer@1.4.2"])
        check("csharp-direct-" + suffix, "pkg:nuget/Newtonsoft.Json@12.0.3", net, verdict)
        check("csharp-transitive-" + suffix, "pkg:nuget/Newtonsoft.Json@12.0.3", net, verdict,
              via=["pkg:nuget/FluentAssertions.Json@6.0.0"])
elif suite == "rust-c":
    for suffix, verdict in [("reach", "reachable"), ("unreach", "unreachable")]:
        check("c-" + suffix, "pkg:github/davegamble/cjson@1.7.10", "CVE-2019-11835", verdict,
              flags=["--scan-results", "scan-results.json"])
        check("rust-transitive-" + suffix, "pkg:cargo/h2@0.3.22", "GHSA-8r5v-vm4m-4g25", verdict,
              via=["pkg:cargo/reqwest@0.11.22", "pkg:cargo/hyper@0.14.28"],
              extra_graphs=["pkg:cargo/hyper-tls@0.5.0"])
else:
    sys.exit(f"Unknown benchmark suite: {suite}")
