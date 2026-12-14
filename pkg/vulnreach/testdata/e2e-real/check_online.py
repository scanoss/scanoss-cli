"""Compare saved server-only CLI reports with the reviewed source matrix. No network."""
from collections import defaultdict
import hashlib
from itertools import groupby
import json
from pathlib import Path
import sys


SOURCE_SHA256 = "e2fa20a60da59f013ee25acc284531ceb146a731f9746605b0fae3738424706c"
NATIVE = {"c-reach", "c-unreach"}
APPLICATION = "pkg:generic/project"
# Intermediaries a positive chain must cross, in order. Other projects call the target directly.
VIA = {
    "npm-transitive": [["pkg:npm/express@4.17.1"], ["pkg:npm/body-parser@1.19.0"]],
    "ruby-transitive": [["pkg:gem/rails-html-sanitizer@1.4.2"]],
    "csharp-transitive": [["pkg:nuget/FluentAssertions.Json@6.0.0"]],
    "rust-transitive": [["pkg:cargo/reqwest@0.11.22", "pkg:cargo/hyper@0.14.28"]],
}


def expectations(source):
    if hashlib.sha256(source).hexdigest() != SOURCE_SHA256:
        sys.exit("Expected the reviewed, sorted 33-row source matrix")
    projects = defaultdict(list)
    for line in source.decode().splitlines():
        project, target, advisory, verdict, reason = line.split("\t")
        if project not in NATIVE:
            projects[project].append((target, advisory, verdict, reason))
    return projects


def routes(project, target):
    """Component sequences that count as the expected route from the application to the target."""
    return [[APPLICATION, *via, target] for via in VIA.get(project.rsplit("-", 1)[0], [[]])]


def components(chain):
    frames = chain.get("frames") if isinstance(chain, dict) else None
    if not isinstance(frames, list) or not all(isinstance(f, dict) for f in frames):
        return None
    return [name for name, _ in groupby(f.get("component") for f in frames)]


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def evidence_errors(report, rules):
    if report.get("vuln_rules_version") != rules:
        yield "wrong or missing rules version"
    stats = report.get("online")
    if not isinstance(stats, dict):
        yield "missing online evidence"
        return
    server = stats.get("server_dependencies")
    local = stats.get("local_dependencies")
    unknown = stats.get("without_server_data", 0)
    if type(server) is not int or server <= 0:
        yield "no confirmed server dependencies"
    if type(local) is not int or local != 0:
        yield "local dependencies not ruled out"
    if type(unknown) is not int or unknown != 0:
        yield "incomplete server coverage"


def index_rows(report):
    rows = defaultdict(list)
    for section in ("verdicts", "not_affected_version"):
        values = report.get(section)
        if values is None:
            continue
        if not isinstance(values, list):
            raise ValueError("expected an array")
        for row in values:
            key = row["purl"], row["version"], row["advisory"]
            rows[key].append((section, row))
    return rows


def mismatch(matches, verdict, reason, expected_routes):
    if len(matches) != 1:
        return f"expected one matching row, got {len(matches)}"
    section, row = matches[0]
    if verdict == "fixed":
        if section != "not_affected_version" or "verdict" in row:
            return "missing explicit version exclusion"
    elif section != "verdicts" or row.get("verdict") != verdict:
        return f"expected verdict {verdict}"
    if row.get("reason", "") != ("" if reason == "-" else reason):
        return f"expected reason {reason}"
    if row.get("partial"):
        return "partial result"
    if section == "verdicts" and row.get("direct") is not (len(expected_routes[0]) == 2):
        return "unexpected direct/transitive flag"
    chains = row.get("call_chains")
    if verdict in ("reachable", "conditional"):
        if not isinstance(chains, list) or not any(components(c) in expected_routes for c in chains):
            return "no chain through the expected components"
    if verdict in ("unreachable", "fixed") and chains:
        return "unexpected call chain"


def check(projects, directory, rules):
    if not rules.strip():
        sys.exit("Expected a non-empty rules version")
    total = sum(map(len, projects.values()))
    passed = 0
    for project, expected in projects.items():
        path = directory / f"online-nofallback-{project}.json"
        try:
            report = json.loads(path.read_bytes(), object_pairs_hook=unique_fields)
            if not isinstance(report, dict):
                raise ValueError("expected a report")
            errors = list(evidence_errors(report, rules))
            rows = index_rows(report)
        except (OSError, ValueError, KeyError, TypeError):
            print(f"{project}: missing or invalid report", file=sys.stderr)
            continue
        for error in errors:
            print(f"{project}: {error}", file=sys.stderr)
        for target, advisory, verdict, reason in expected:
            purl, version = target.rsplit("@", 1)
            problem = mismatch(rows[purl, version, advisory], verdict, reason, routes(project, target))
            if problem:
                print(f"{project} {target} {advisory}: {problem}", file=sys.stderr)
            elif not errors:
                passed += 1
    print(f"{passed}/{total} saved report expectations matched; 2 vendored C cases excluded")
    return passed == total


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: check_online.py RESULTS_TSV REPORT_DIR EXPECTED_RULES_VERSION")
    try:
        baseline = Path(sys.argv[1]).read_bytes()
    except OSError:
        sys.exit("Cannot read the source matrix")
    sys.exit(0 if check(expectations(baseline), Path(sys.argv[2]), sys.argv[3]) else 1)
