"""Offline checks for the matrix runner. No CLI, registry cache or worker needed."""
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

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
