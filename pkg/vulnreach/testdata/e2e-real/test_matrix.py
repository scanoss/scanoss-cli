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
        self.row = dict(self.target, verdict="unknown", reason="only_from_uncalled_code")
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
        row = dict(self.target, verdict="reachable")
        self.report["verdicts"] = [row]
        self.assertFalse(self.verify(self.report, "reachable", "-"))
        row["call_chains"] = [{"frames": [{"component": "pkg:gem/example@1"}]}]
        self.assertTrue(self.verify(self.report, "reachable", "-"))
        row["verdict"] = "unreachable"
        self.assertFalse(self.verify(self.report, "unreachable", "-"))
