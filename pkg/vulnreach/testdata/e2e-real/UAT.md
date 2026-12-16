# Collect a fresh UAT reachability matrix

Use this procedure for an approved test against shared UAT. The scheduled source
matrix and the CMS replay can run without a service key. Neither tests UAT.

## 1. Freeze the inputs

Start in this directory in a clean checkout of the candidate tag. Record UTC time,
commit, Go version, CLI hash and reach version. Use the same candidate for both
passes. Prepare the dependency caches as described in the [matrix guide](README.md).
The offline path needs both npm installs, Maven sources, Go and Cargo caches, the
Ruby, NuGet and C source tree and the pinned Python site-packages. Use absolute paths.
Do not place a project, output files or keys in a shared working directory.

Set SOURCES to the source root, PY_SITE to site-packages and EXPECTED_RULES to the
version independently approved for UAT. Use a Go installation that satisfies go.mod
even with GOTOOLCHAIN=local. Start a fresh Bash session without tracing or a service
key. The source and CMS results have different row counts.

```bash
OUT=$(mktemp -d)
export OUT
printf 'Evidence directory %s\n' "$OUT"
export GOWORK=off GOPROXY=off
export CLI="$OUT/scanoss-cli"
export SOURCES PY_SITE EXPECTED_RULES
(
set -euo pipefail
umask 077
: "${OUT:?}" "${SOURCES:?}" "${PY_SITE:?}" "${EXPECTED_RULES:?}"
unset CMS_WORKER SCANOSS_API_KEY
git rev-parse HEAD > "$OUT/revision"
(cd ../../../.. && go build -mod=readonly -o "$CLI" ./cmd/scanoss-cli)
go version -m "$CLI" > "$OUT/modules"
sha256sum "$CLI" > "$OUT/cli.sha256"
./run-matrix.sh --offline "$SOURCES" "$PY_SITE" > "$OUT/raw.tsv" 2> "$OUT/source.log"
LC_ALL=C sort "$OUT/raw.tsv" > "$OUT/source.tsv"
test "$(wc -l < "$OUT/source.tsv")" -eq 33
)
```

Stop if the subshell failed. Keep the printed directory for diagnosis.
If you also ran the optional worker, first check its successful exit and 39 rows.
Compare its 33 non-CMS rows to source.tsv. Keep the six cms- rows in the worker
record. A partial run never qualifies.

## 2. Collect once

Inject SCANOSS_API_KEY into the following process from the approved UAT secret
store. Do not put its value in shell history or flags. The example uses only the
fixed UAT endpoint. It reads the pinned project set from the validator, checks
source digests and creates a new report directory. It stages the Rust pair with
the same lockfile. Allow access only to the fixture inputs and approved endpoint.

```bash
(
set -euo pipefail
umask 077
: "${OUT:?}"
python3 -B - <<'PY' > "$OUT/collector.log" 2>&1
import os, shutil, subprocess, sys
from pathlib import Path
import matrix, check_online

cli = Path(os.environ["CLI"]).resolve(strict=True)
out = Path(os.environ["OUT"]).resolve()
rules = os.environ["EXPECTED_RULES"]
projects = check_online.expectations((out / "source.tsv").read_bytes())
if len(projects) != 24 or not rules.strip():
    sys.exit("Check the baseline and the approved rules version")
key = os.environ.pop("SCANOSS_API_KEY").strip()
if not key:
    sys.exit("Missing test key")
reports = out / "reports"
reports.mkdir(mode=0o700)
work = out / "inputs"
work.mkdir(mode=0o700)
root, suite = matrix.prepare(work, [os.environ["SOURCES"], os.environ["PY_SITE"]])
home = work / "home"
(home / ".m2").mkdir(parents=True)
(home / ".m2/repository").symlink_to(Path.home() / ".m2/repository")
env = {k: v for k, v in os.environ.items() if not k.startswith("SCANOSS_")}
env.update(HOME=str(home), CARGO_HOME=os.environ.get("CARGO_HOME", str(Path.home()/".cargo")),
           GOMODCACHE=subprocess.check_output(["go", "env", "GOMODCACHE"], text=True).strip(),
           GEM_HOME=str(root / "gems"), GEM_PATH="", NUGET_SOURCES=str(root / "nuget-sources"),
           SCANOSS_API_KEY=key)
for name in sorted(projects):
    folder = suite / "projects" / name
    extra = ["--python-packages", str(work / "python")] if name.startswith("py-") else []
    if name.startswith("rust-"):
        dest = work / name
        shutil.copytree(folder / "src", dest / "src")
        for f in ("Cargo.toml", "Cargo.lock"):
            shutil.copy(suite / "projects/rust-transitive-reach" / f, dest / f)
        folder = dest
    result = subprocess.run([cli, "vulnerabilities", "reach", ".", "--format", "json",
                             "--api-url", "https://uat.scanoss.com", "--offline=false",
                             "--no-offline-fallback", "--no-cache", *extra],
                            cwd=folder, env=env, capture_output=True, timeout=600)
    if key.encode() in result.stdout + result.stderr:
        sys.exit(f"{name} returned sensitive output. Discarded both streams.")
    if result.returncode:
        path = reports / f"{name}.stderr"
        with path.open("xb") as failure:
            failure.write(result.stderr)
        sys.exit(f"{name} exited {result.returncode}. Inspect {path} privately.")
    (reports / f"online-nofallback-{name}.json").write_bytes(result.stdout)
    print(name, "collected", flush=True)
sys.exit(0 if check_online.check(projects, reports, rules) else 1)
PY
)
status=$?
unset SCANOSS_API_KEY
printf 'Collector exit %s. Inspect %s/collector.log privately.\n' "$status" "$OUT"
(test "$status" -eq 0)
```

## 3. Decide and hand over

Redact private paths, headers and identifiers before sharing diagnostics.
Require exit zero, 24 new JSON files, 31 matches, the approved rules version,
positive server counts, zero local dependencies and zero without server data.
The two C projects require an OSS inventory and remain local even with fallback
disabled. Check the [route and version rules](README.md#check-saved-online-reports-without-contacting-the-server).
The regression includes a known PyYAML over-report and an inconclusive REXML case.

Record the API build and attached graph files with the service operator. A pass
with a UAT overlay is evidence only for that combination. Keep hashes, counts,
the exact time window, exit codes and sanitized failures. Restrict raw reports.
On a mismatch preserve that directory and retry in a fresh one after diagnosis.
Never update the expected digest to accept drift. Rechecking saved reports alone
cannot prove the serving node, command flags, timestamp or freshness.
