# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

"""Check the license texts and the SPDX header of every file in the repository."""

import hashlib
from pathlib import Path
import subprocess
import sys

COPYRIGHT = "SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc."
CODE = "MIT OR Apache-2.0 OR MulanPSL-2.0"
DOCUMENTS = "CC-BY-4.0"
HEADER_LINES = 4

# The SHA-256 digest of each reviewed license text.
LICENSES = {
    "LICENSE-APACHE": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
    "LICENSE-MIT": "958c0e61f0ccde102a636644133533b4c76c939765acdbb790791f68546000f3",
    "LICENSE-MULAN": "eb7a1d713eb919b146787629e22e4c975cb701f529a65d4d7e0fcd417558bf1c",
    "LICENSES/CC-BY-4.0.txt": "d557539df68e771cc1eedcc91d13f70fca930e508d11eedcafa4b15db49e3744",
}


def terms(path):
    """Return the license expression that the file at this relative path carries."""
    document = (path.endswith(".md") or path == "CITATION.cff"
                or path.startswith(".github/ISSUE_TEMPLATE/"))
    return DOCUMENTS if document else CODE


def header_value(line):
    """Return a header line without its comment marks."""
    return line.strip().removeprefix("<!--").removesuffix("-->").strip("#/ ")


def problems(root, paths):
    """Return a line for each license text or header that breaks the rules."""
    found = [f"{path}: the license text is missing" for path in LICENSES if path not in paths]
    for path in paths:
        data = (root / path).read_bytes()
        if path in LICENSES:
            if hashlib.sha256(data).hexdigest() != LICENSES[path]:
                found.append(f"{path}: the text differs from the reviewed copy")
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            found.append(f"{path}: not UTF-8 text, so it cannot carry an SPDX header; "
                         "add a rule for this kind of file to tools/check.py")
            continue
        head = [header_value(line) for line in text.splitlines()[:HEADER_LINES]]
        for line in (COPYRIGHT, f"SPDX-License-Identifier: {terms(path)}"):
            if line not in head:
                found.append(f"{path}: the first {HEADER_LINES} lines lack '{line}'")
    return found


def main():
    root = Path(__file__).resolve().parents[1]
    listed = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        check=True, capture_output=True).stdout.decode().split("\0")
    # A deleted file stays listed until the deletion is staged.
    paths = sorted({path for path in listed if path and (root / path).is_file()})
    found = problems(root, paths)
    for line in found:
        print(line, file=sys.stderr)
    if not found:
        print(f"check: {len(paths)} files carry their license terms")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
