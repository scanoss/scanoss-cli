"""Offline checks for the matrix runner. No CLI, registry cache or worker needed."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

import check_online
import matrix


class MatrixTests(unittest.TestCase):
    def test_incomplete_or_duplicate_results(self):
        row = ["example", "pkg:gem/example@1", "test", "reachable", "-"]
        self.assertEqual(matrix.checked_rows([row], 1), [row])
        for rows, count in [([], 1), ([row], 2), ([row, row], 2), ([row[:-1]], 1),
                            ([row[:3] + ["invalid", "-"]], 1)]:
            with self.subTest(rows=rows), self.assertRaises(SystemExit):
                matrix.checked_rows(rows, count)

    def test_timing_records(self):
        prefix = b"SCANOSS_REACH_TIMINGS "
        times = dict.fromkeys(matrix.TIMING_FIELDS, 1)
        times["total_ms"] = 5
        line = prefix + json.dumps(times).encode()
        self.assertEqual(matrix.timing_values(b"noise\n" + line + b"\n"), [1, 1, 1, 1, 1, 5])
        for bad in (b"", line + b"\n" + line, prefix + b"invalid", prefix + b"{}"):
            with self.assertRaises(SystemExit):
                matrix.timing_values(bad)
        for change in (dict(fetch_ms=-1), dict(parse_ms=True), dict(total_ms=4),
                       dict(analyze_ms=0.5), dict(token="secret")):
            with self.assertRaises(SystemExit):
                matrix.timing_values(prefix + json.dumps(dict(times, **change)).encode())

    def test_unsafe_source_archive(self):
        for name, kind in [("lib/../escape.rb", tarfile.REGTYPE), ("lib/link.rb", tarfile.SYMTYPE),
                           ("lib/hardlink.rb", tarfile.LNKTYPE)]:
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w:gz") as archive:
                entry = tarfile.TarInfo(name)
                entry.type = kind
                entry.linkname = "target.rb"
                archive.addfile(entry)
            stream.seek(0)
            with self.subTest(member=name), tempfile.TemporaryDirectory() as work:
                with self.assertRaisesRegex(SystemExit, "unsafe"):
                    matrix.unpack(stream, Path(work) / "gem", "lib", [".rb"])
                self.assertEqual(list(Path(work).iterdir()), [])

    def test_source_drift(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder / "test.rb").write_text("changed")
            with self.assertRaisesRegex(SystemExit, "checksum"):
                matrix.verify(folder, ".rb", matrix.GEMS["rexml-3.2.5"])


class OnlineTests(unittest.TestCase):
    def setUp(self):
        self.target = {"purl": "pkg:gem/example", "version": "1", "advisory": "test"}
        self.stats = {"server_dependencies": 1, "local_dependencies": 0}
        self.row = dict(self.target, verdict="unknown", reason="only_from_uncalled_code", direct=True)
        self.report = {"vuln_rules_version": "v1", "online": self.stats, "verdicts": [self.row]}

    def verify(self, report, want="unknown", reason="only_from_uncalled_code"):
        projects = {"example": [("pkg:gem/example@1", "test", want, reason)]}
        with tempfile.TemporaryDirectory() as work, redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            if report is not None:
                path = Path(work) / "online-nofallback-example.json"
                path.write_text(report if isinstance(report, str) else json.dumps(report))
            return check_online.check(projects, Path(work), "v1")

    def test_baseline_pin(self):
        workflow = Path(__file__).resolve().parents[4] / ".github/workflows/vulnreach-matrix.yml"
        self.assertIn(f'if digest != "{check_online.SOURCE_SHA256}"', workflow.read_text())
        with self.assertRaisesRegex(SystemExit, "reviewed"):
            check_online.expectations(b"partial matrix\n")

    def test_requires_server_only_evidence(self):
        for stats in (None, {}, {"server_dependencies": 1}, dict(self.stats, local_dependencies=1),
                      dict(self.stats, server_dependencies=0), dict(self.stats, server_dependencies=True),
                      dict(self.stats, without_server_data=1)):
            with self.subTest(stats=stats):
                self.assertFalse(self.verify(dict(self.report, online=stats)))
        for report in (None, "bad json", [], dict(self.report, vuln_rules_version="v2"),
                       {"online": self.stats, "verdicts": [self.row]},
                       '{"online": null, ' + json.dumps(self.report)[1:]):
            with self.subTest(report=report):
                self.assertFalse(self.verify(report))

    def test_exact_target_even_with_other_advisories(self):
        self.report["verdicts"].append(dict(self.row, advisory="unrelated"))
        self.assertTrue(self.verify(self.report))
        for rows in ([], [self.row, self.row], [dict(self.row, version="2")],
                     [dict(self.row, reason="different")], [dict(self.row, partial=True)],
                     [dict(self.row, verdict="reachable")]):
            with self.subTest(rows=rows):
                self.assertFalse(self.verify(dict(self.report, verdicts=rows)))
        self.assertFalse(self.verify(dict(self.report, not_affected_version=[self.target])))

    def test_fixed_requires_explicit_exclusion(self):
        fixed = dict(self.report, verdicts=None, not_affected_version=[self.target])
        self.assertTrue(self.verify(fixed, "fixed", "-"))
        self.assertFalse(self.verify(dict(fixed, not_affected_version=[]), "fixed", "-"))
        fake = dict(self.report, verdicts=[dict(self.target, verdict="fixed")])
        self.assertFalse(self.verify(fake, "fixed", "-"))

    def test_chain_consistency(self):
        row = dict(self.target, verdict="reachable", direct=True)
        self.report["verdicts"] = [row]
        self.assertFalse(self.verify(self.report, "reachable", "-"))
        frames = [{"component": "pkg:generic/project"}, {"component": "pkg:gem/example@1"}]
        row["call_chains"] = [{"frames": frames}]
        self.assertTrue(self.verify(self.report, "reachable", "-"))
        row["verdict"] = "unreachable"
        self.assertFalse(self.verify(self.report, "unreachable", "-"))

    def test_chain_route(self):
        target = "pkg:gem/loofah@2.18.0"
        via = "pkg:gem/rails-html-sanitizer@1.4.2"

        def passes(names, project="ruby-transitive-reach", direct=False):
            frames = [{"component": name} for name in names]
            row = {"purl": "pkg:gem/loofah", "version": "2.18.0", "advisory": "test",
                   "verdict": "reachable", "direct": direct, "call_chains": [{"frames": frames}]}
            report = {"vuln_rules_version": "v1", "online": self.stats, "verdicts": [row]}
            with tempfile.TemporaryDirectory() as work, redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                (Path(work) / f"online-nofallback-{project}.json").write_text(json.dumps(report))
                return check_online.check({project: [(target, "test", "reachable", "-")]}, Path(work), "v1")

        app = check_online.APPLICATION
        self.assertTrue(passes([app, app, via, via, target]))
        self.assertTrue(passes([app, target], project="ruby-direct-reach", direct=True))
        # A verdict alone is not enough: the chain must cross the intermediary, in order, from the application.
        for names in ([app, target], [app, "pkg:gem/other@1", target], [via, target],
                      [app, via], [app, target, via], [app, via, target, via]):
            with self.subTest(names=names):
                self.assertFalse(passes(names))
        self.assertFalse(passes([app, via, target], direct=True))
        self.assertFalse(passes([app, via, target], project="ruby-direct-reach", direct=True))
        self.assertFalse(passes([app, target], project="ruby-direct-reach", direct=False))
