# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

from pathlib import Path
import unittest

import identity_fixture

FIXTURE = Path(__file__).parents[1] / "crates/purrack-identity/tests/fixture/account.json"


class Fixture(unittest.TestCase):
    def test_signs_as_rfc_6979_states(self):
        # Appendix A.2.5, P-256 with SHA-256 and the message "sample". Its s is
        # in the upper half, so the lower one stands here.
        key = identity_fixture.Key(identity_fixture.P256, "")
        key.secret = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
        r = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
        s = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8
        low = identity_fixture.P256.order - s
        self.assertEqual(key.sign(b"sample"), r.to_bytes(32, "big") + low.to_bytes(32, "big"))

    def test_the_repository_holds_what_the_generator_writes(self):
        self.assertEqual(FIXTURE.read_text(encoding="utf-8"), identity_fixture.text())


if __name__ == "__main__":
    unittest.main()
