# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

"""Test that the checker accepts a correct tree and refuses each kind of fault."""

from pathlib import Path
import shutil
import tempfile
import unittest

import check

ROOT = Path(__file__).resolve().parents[1]


class Problems(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "LICENSES").mkdir()
        for path in check.LICENSES:
            shutil.copyfile(ROOT / path, self.root / path)
        for folder in check.VENDORED:
            shutil.copytree(ROOT / folder, self.root / folder)
        self.write("guide.md", check.DOCUMENTS)
        self.write("tool.py", check.CODE)

    def write(self, path, expression):
        (self.root / path).write_text(
            f"# {check.COPYRIGHT}\n# SPDX-License-Identifier: {expression}\n", encoding="utf-8")

    def found(self):
        paths = [path.relative_to(self.root).as_posix()
                 for path in self.root.rglob("*") if path.is_file()]
        return check.problems(self.root, paths)

    def test_accepts_a_correct_tree(self):
        self.assertEqual(self.found(), [])

    def test_refuses_the_terms_of_the_other_kind(self):
        self.write("guide.md", check.CODE)
        self.write("tool.py", check.DOCUMENTS)
        self.assertEqual({line.split(":")[0] for line in self.found()}, {"guide.md", "tool.py"})

    def test_refuses_a_file_without_a_header(self):
        (self.root / "tool.py").write_text("pass\n", encoding="utf-8")
        self.assertEqual(len(self.found()), 2)

    def test_reads_the_header_of_a_json_file_from_strings(self):
        header = f'  "{check.COPYRIGHT}",\n  "SPDX-License-Identifier: {check.CODE}"\n'
        (self.root / "data.json").write_text(f"[\n{header}]\n", encoding="utf-8")
        self.assertEqual(self.found(), [])
        (self.root / "data.json").write_text("[]\n", encoding="utf-8")
        self.assertEqual(len(self.found()), 2)
        # Strings are no header where the file can carry a comment.
        (self.root / "data.json").unlink()
        (self.root / "tool.py").write_text(f"[\n{header}]\n", encoding="utf-8")
        self.assertEqual({line.split(":")[0] for line in self.found()}, {"tool.py"})

    def test_refuses_a_second_license_below_the_header(self):
        with (self.root / "tool.py").open("a", encoding="utf-8") as text:
            text.write("\n# SPDX-License-Identifier: GPL-3.0-only\n")
        self.assertEqual(self.found(), ["tool.py: also declares 'SPDX-License-Identifier: GPL-3.0-only'"])

    def test_refuses_a_link(self):
        (self.root / "link.py").symlink_to("tool.py")
        self.assertEqual(len(self.found()), 1)

    def test_accepts_an_image_and_refuses_text_in_its_place(self):
        card = "docs/social-preview.png"
        (self.root / "docs").mkdir()
        (self.root / card).write_bytes(check.PNG_SIGNATURE + b"\x00\xff")
        self.assertEqual(self.found(), [])
        self.write(card, check.CODE)
        self.assertEqual(self.found(), [f"{card}: not a PNG image"])
        (self.root / card).unlink()
        (self.root / "docs/unrecorded.png").write_bytes(check.PNG_SIGNATURE + b"\x00\xff")
        self.assertEqual([line.split(":")[0] for line in self.found()], ["docs/unrecorded.png"])

    def test_refuses_an_altered_or_missing_license_text(self):
        with (self.root / "LICENSE-MIT").open("ab") as text:
            text.write(b"\n")
        (self.root / "LICENSE-MULAN").unlink()
        self.assertEqual(len(self.found()), 2)

    def test_refuses_altered_added_or_missing_material_from_elsewhere(self):
        for folder in check.VENDORED:
            file = next(path for path in (self.root / folder).rglob("*") if path.is_file())
            original = file.read_bytes()
            file.write_bytes(original + b"\n")
            self.assertEqual(len(self.found()), 1)
            file.unlink()
            self.assertEqual(len(self.found()), 1)
            file.write_bytes(original)
            self.write(f"{folder}added.py", check.CODE)
            self.assertEqual(len(self.found()), 1)
            (self.root / folder / "added.py").unlink()


if __name__ == "__main__":
    unittest.main()
