"""Static source preparation and regression checks for run-matrix.sh."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile

HERE = Path(__file__).resolve().parent
GEMS = {
    "rexml-3.2.5": "69649e7d5001c0580416339c384b81c53e623ea131ef490e57277d0c406a62f9",
    "loofah-2.18.0": "8bad76f12ab4c162a67b37a7ae02723fa174493dad0e640ed7aa8b1afdd27749",
    "rails-html-sanitizer-1.4.2": "92cd65031eeb3ad53a1944d60740b479127d95a60191e09f535ff4bd6fb3b7bd",
}
NET = "nuget-sources/Newtonsoft.Json@12.0.3"
JSON_TAG = "https://github.com/JamesNK/Newtonsoft.Json/archive/refs/tags/12.0.3.tar.gz"
# The commit tagged 6.0.0.
FLUENT_COMMIT = "33c9a0dbd06590b0fb5d02109c5a259b350c0fb0"
FLUENT = "nuget-sources/FluentAssertions.Json@6.0.0"
FLUENT_ARCHIVE = f"https://github.com/fluentassertions/fluentassertions.json/archive/{FLUENT_COMMIT}.tar.gz"
C_TAG = "https://github.com/DaveGamble/cJSON/archive/refs/tags/v1.7.10.tar.gz"
YAML = ("https://files.pythonhosted.org/packages/64/c2/"
        "b80047c7ac2478f9501676c988a5411ed5572f35d1beff9cae07d321512c/PyYAML-5.3.1.tar.gz")
REQUESTS = ("https://files.pythonhosted.org/packages/96/80/"
            "034ffeca15c0f4e01b7b9c6ad0fb704b44e190cde4e757edbd60be404c41/requests-2.30.0-py3-none-any.whl")
LIMIT = 64 * 1024 * 1024


def fetch(url, digest=None):
    raw = subprocess.check_output(["curl", "-q", "--proto", "=https", "-fsSL", "--max-time", "120",
                                   "--max-filesize", str(LIMIT), url])
    if digest and hashlib.sha256(raw).hexdigest() != digest:
        sys.exit(f"archive checksum mismatch: {url}")
    return io.BytesIO(raw)


def write(root, name, data):
    if name.is_absolute() or ".." in name.parts:
        sys.exit(f"unsafe archive path: {name}")
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as out:
        out.write(data)


def unpack(stream, root, prefix, suffixes):
    # Never extract links, devices, executable modes or archive ownership.
    remaining = LIMIT
    with tarfile.open(fileobj=stream, mode="r|gz") as archive:
        for member in archive:
            path = Path(member.name)
            if member.isdir() or not path.is_relative_to(prefix):
                continue
            if not member.isfile() or ".." in path.parts or path.is_absolute():
                sys.exit(f"unsafe archive member: {path}")
            if path.suffix not in suffixes:
                continue
            remaining -= member.size
            if remaining < 0:
                sys.exit("source archive exceeds size limit")
            write(root, path.relative_to(prefix), archive.extractfile(member).read())


def download(root, site):
    for gem in GEMS:
        with tarfile.open(fileobj=fetch(f"https://rubygems.org/downloads/{gem}.gem"), mode="r:") as package:
            data = package.getmember("data.tar.gz")
            if not data.isfile() or data.size > LIMIT:
                sys.exit(f"invalid gem payload: {gem}")
            unpack(package.extractfile(data), root / "gems" / gem, ".", [".rb"])
    unpack(fetch(JSON_TAG), root / NET, "Newtonsoft.Json-12.0.3/Src/Newtonsoft.Json", [".cs", ".csproj"])
    unpack(fetch(FLUENT_ARCHIVE), root / FLUENT, f"fluentassertions.json-{FLUENT_COMMIT}/Src/FluentAssertions.Json",
           [".cs", ".csproj"])
    unpack(fetch(C_TAG), root / "c-src/cJSON-1.7.10", "cJSON-1.7.10", [".c", ".h"])

    # No setup.py, installations, imports or native extensions from the example packages.
    yaml = fetch(YAML, "b8eac752c5e14d3eca0e6dd9199cd627518cb5ec06add0de9d32baeee6fe645d")
    unpack(yaml, site / "yaml", "PyYAML-5.3.1/lib3/yaml", [".py"])
    wheel = fetch(REQUESTS, "10e94cc4f3121ee6da529d358cdaeaff2f1c409cd377dbc72b825852f2f7e294")
    with zipfile.ZipFile(wheel) as archive:
        for member in archive.infolist():
            if member.filename.startswith("requests/") and member.filename.endswith(".py"):
                if stat.S_ISLNK(member.external_attr >> 16):
                    sys.exit("unexpected wheel symlink")
                write(site, Path(member.filename), archive.read(member))


def verify(folder, suffix, expected):
    digest = hashlib.sha256()
    files = sorted(folder.rglob("*" + suffix))
    for path in files:
        if path.is_symlink() or not path.resolve().is_relative_to(folder.resolve()):
            sys.exit(f"unexpected source link: {path}")
        key = path.relative_to(folder).as_posix().encode()
        digest.update(key + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    if digest.hexdigest() != expected:
        sys.exit(f"source checksum mismatch: {folder.name}")
    return files


def check_sources(root, site, python):
    for gem, digest in GEMS.items():
        verify(root / "gems" / gem, ".rb", digest)
    verify(root / NET, ".cs", "8d280fbb22aee432f389b662f3b4a890fd4416ade2ad5c7b9e2d82bbcd52e747")
    verify(root / FLUENT, ".cs", "8ae80f757365f248643a56a296ee0b049b8c0c1dfb25f64a630c77446cefbebd")
    # Use only the verified pure Python sources and regenerate a minimal static inventory.
    for module, dist, digest in [
        ("yaml", "pyyaml-5.3.1", "d3163b340126fac3b00d1445474a3f09ab57177113d607882c12e850495d96e8"),
        ("requests", "requests-2.30.0", "c5752292b358b9dd5b09f6250ad1960bea82e66c8179c088f6ffc8ea22164e3c"),
    ]:
        files = verify(site / module, ".py", digest)
        record = python / (dist + ".dist-info") / "RECORD"
        record.parent.mkdir(parents=True)
        with record.open("w") as out:
            for path in files:
                name = path.relative_to(site)
                write(python, name, path.read_bytes())
                print(f"{name},,", file=out)


def prepare(work, offline):
    """The prepare mode must never run npm ci or go mod download in the checkout."""
    site = work / "packages"
    if offline:
        root, site = [Path(p).resolve(strict=True) for p in offline]
        if (site / "lib").is_dir():
            sites = list((site / "lib").glob("python*/site-packages"))
            if len(sites) != 1:
                sys.exit("pass an explicit Python site-packages directory")
            site = sites[0]
        suite = HERE
    else:
        root, suite = work / "sources", work / "fixtures"
        download(root, site)
        shutil.copytree(HERE, suite, ignore=shutil.ignore_patterns("node_modules", ".venv", "venv"))
        commands = {
            "go-*": ["go", "mod", "download"],
            "java-*": ["mvn", "-q", "-B", "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:sources"],
            "npm-*": ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
            "rust-transitive-reach": ["cargo", "fetch", "--locked"],
        }
        for pattern, command in commands.items():
            for project in sorted((suite / "projects").glob(pattern)):
                subprocess.run(command, cwd=project, check=True, stdout=sys.stderr)
    check_sources(root, site, work / "python")
    return root, suite


TIMING_FIELDS = ("fetch_ms", "parse_ms", "resolve_ms", "analyze_ms", "render_ms", "total_ms")


def timing_values(stderr):
    prefix = b"SCANOSS_REACH_TIMINGS "
    records = [line[len(prefix):] for line in stderr.splitlines() if line.startswith(prefix)]
    if len(records) != 1:
        sys.exit("expected one reach timing record")
    try:
        values = json.loads(records[0])
    except (ValueError, UnicodeError):
        sys.exit("invalid reach timing record")
    if (not isinstance(values, dict) or set(values) != set(TIMING_FIELDS)
            or any(type(ms) is not int or ms < 0 for ms in values.values())
            or sum(values[k] for k in TIMING_FIELDS[:-1]) > values["total_ms"]):
        sys.exit("invalid reach timings")
    return [values[k] for k in TIMING_FIELDS]


def source_report(command, cwd, env=None):
    if os.environ.get("SCANOSS_REACH_TIMINGS") != "1":
        return json.loads(subprocess.check_output(command, cwd=cwd, env=env))
    run = subprocess.run(command, cwd=cwd, env=env, capture_output=True)
    if run.returncode:
        sys.stderr.buffer.write(run.stderr)
        run.check_returncode()
    report = json.loads(run.stdout)
    print("reach_timing", cwd.name, *timing_values(run.stderr), sep="\t", file=sys.stderr)
    return report


def legacy(cli, suite, python):
    expected = []
    for line in (HERE / "expected.txt").read_text().splitlines():
        project, dependency, advisory, verdict, reason = line.split()
        expected.append([project, "pkg:" + dependency, advisory, verdict, reason])
    # Keep only Maven/Go source caches available, never ~/.scanoss/settings.json.
    home = cli.parent / "home"
    (home / ".m2").mkdir(parents=True)
    (home / ".m2/repository").symlink_to(Path.home() / ".m2/repository", target_is_directory=True)
    cache = subprocess.check_output(["go", "env", "GOMODCACHE"], cwd=HERE, text=True).strip()
    env = dict(os.environ, HOME=str(home), GOMODCACHE=cache)
    actual = []
    for project in dict.fromkeys(row[0] for row in expected):
        command = [cli, "vulnerabilities", "reach", ".", "--rules-dir", HERE / "cards", "--offline",
                   "--format", "json"]
        fixed = []
        if project.startswith("py-"):
            command.extend(["--python-packages", python])
            fixed = [("pkg:pypi/pyyaml", "5.3.1", "GHSA-6757-jp84-gxfx")]
        result = source_report(command, suite / "projects" / project, env)
        if [(e["purl"], e["version"], e["advisory"])
                for e in result.get("not_affected_version") or []] != fixed:
            sys.exit(f"{project}: unexpected fixed-version inventory")
        graphs = {(g["purl"], g["version"]) for g in result["graphs"] if g["graph"] is True}
        if len(graphs) != len(result["graphs"]):
            sys.exit(f"{project}: missing or duplicate graph")
        expect_direct = not project.startswith("npm-")
        if not expect_direct and not {("pkg:npm/express", "4.17.1"), ("pkg:npm/body-parser", "1.19.0")} <= graphs:
            sys.exit(f"{project}: missing npm intermediary")
        for v in result["verdicts"] or []:
            if (v["purl"], v["version"]) not in graphs or v.get("partial"):
                sys.exit(f"{project}: missing graph or incomplete result for {v['purl']}")
            if v["direct"] is not expect_direct:
                sys.exit(f"{project}: unexpected direct/transitive flag")
            chains = v.get("call_chains") or []
            if v["verdict"] in ("reachable", "conditional") and not chains:
                sys.exit(f"{project}: no positive chain")
            if v["verdict"] == "unreachable" and chains:
                sys.exit(f"{project}: unexpected negative chain")
            actual.append([project, v["purl"] + "@" + v["version"], v["advisory"], v["verdict"],
                           v.get("reason") or "-"])
    if actual != expected:
        sys.exit(f"legacy verdicts differ from expected.txt: {actual}")
    return actual


def checked_rows(rows, count):
    if len(rows) != count or len({tuple(row[:3]) for row in rows}) != count:
        sys.exit(f"expected {count} distinct results, got {len(rows)} rows")
    for row in rows:
        if len(row) != 5 or not row[1].startswith("pkg:") or row[3] not in {
                "reachable", "unreachable", "conditional", "unknown", "fixed"}:
            sys.exit(f"unexpected benchmark row: {row}")
    return rows


def main(work, offline):
    cli = work / "scanoss-cli"
    root, suite = prepare(work, offline)
    rows = checked_rows(legacy(cli, suite, work / "python"), 18)
    # The source and CMS scripts independently check each ID, verdict and call path.
    scripts = [("run-ruby-csharp.sh", 11, cli), ("run-rust-c.sh", 4, cli)]
    if "CMS_WORKER" in os.environ:
        scripts.append(("run-cms.sh", 6, os.environ["CMS_WORKER"]))
    for script, count, binary in scripts:
        command = [HERE / script, root, binary]
        if script == "run-cms.sh":
            command.append(suite)
        output = subprocess.check_output(command, text=True)
        rows.extend(checked_rows([line.split() for line in output.splitlines()], count))
    for row in checked_rows(rows, 39 if "CMS_WORKER" in os.environ else 33):
        print(*row, sep="\t")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[3:])
