# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

from pathlib import Path
import unittest

import repository_fixture

FIXTURE = Path(__file__).parents[1] / "crates/purrack-repo/tests/fixture/repository.json"


class Fixture(unittest.TestCase):
    def test_the_repository_holds_what_the_generator_writes(self):
        self.assertEqual(FIXTURE.read_text(encoding="utf-8"), repository_fixture.text())


if __name__ == "__main__":
    unittest.main()
