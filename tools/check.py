# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

"""Check the license texts and the SPDX header of every file in the repository."""

import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

COPYRIGHT = "SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc."
CODE = "MIT OR Apache-2.0 OR MulanPSL-2.0"
DOCUMENTS = "CC-BY-4.0"
IDENTIFIER = "SPDX-License-Identifier:"
# A declaration has nothing but comment marks before it.
DECLARATION = re.compile(rf"\W*{IDENTIFIER}")
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
HEADER_LINES = 4
# A second declaration this near the top means that other terms also apply.
DECLARATION_LINES = 20

# The SHA-256 digest of each reviewed license text.
LICENSES = {
    "LICENSE-APACHE": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
    "LICENSE-MIT": "958c0e61f0ccde102a636644133533b4c76c939765acdbb790791f68546000f3",
    "LICENSE-MULAN": "eb7a1d713eb919b146787629e22e4c975cb701f529a65d4d7e0fcd417558bf1c",
    "LICENSES/CC-BY-4.0.txt": "d557539df68e771cc1eedcc91d13f70fca930e508d11eedcafa4b15db49e3744",
}


# Each folder of unchanged material from elsewhere, whose terms stand in it or in PROVENANCE.md,
# with the SHA-256 digest of the output of sha256sum for its sorted files.
VENDORED = {
    "crates/purrack-archive/tests/vectors/":
        "f7547951c9ae0890ad10357066fdfefd10796d8e3fe0a61338aaeda6c5f19a72",
    "crates/purrack-atproto/tests/interop/":
        "0aff256af571bc7a85df64f09ff4247d87b74f74f01358b57f41c5ea01175023",
    "crates/purrack-identity/tests/interop/":
        "d3ba408bf8135c4f7184cadf489b36a9f2313ecb885d31d94675834aedf66410",
    "crates/purrack-repo/tests/interop/":
        "eee8e17573f0500e12b57a987a790f4a99b2f4e300fd7414aec5c81796957d47",
}

# The images, which cannot carry a header. PROVENANCE.md states their terms.
IMAGES = {"docs/social-preview.png", "docs/social-preview-square.png"}

# Cargo writes this file and drops comments that it did not write.
GENERATED = {"Cargo.lock"}


def terms(path):
    """Return the license expression that the file at this relative path carries."""
    document = (path.endswith(".md") or path == "CITATION.cff"
                or path.startswith(".github/ISSUE_TEMPLATE/"))
    return DOCUMENTS if document else CODE


def header_value(line, path):
    """Return a header line without its comment marks, or without those of a string in JSON."""
    if path.endswith(".json"):
        return line.strip().strip("\", ")
    return line.strip().removeprefix("<!--").removesuffix("-->").strip("#/*- ")


def vendored(path):
    """Return the folder of unchanged material that holds this path, if any."""
    return next((folder for folder in VENDORED if path.startswith(folder)), None)


def folder_digest(root, paths):
    """Return the digest of the names and contents of these files."""
    listing = hashlib.sha256()
    for path in sorted(paths):
        content = hashlib.sha256((root / path).read_bytes()).hexdigest()
        listing.update(f"{content}  {path}\n".encode())
    return listing.hexdigest()


def problems(root, paths):
    """Return a line for each license text or header that breaks the rules."""
    found = [f"{path}: the license text is missing" for path in LICENSES if path not in paths]
    folders = {folder: [] for folder in VENDORED}
    for path in paths:
        if (root / path).is_symlink() or not (root / path).is_file():
            found.append(f"{path}: not a regular file; add a rule for it to tools/check.py")
            continue
        data = (root / path).read_bytes()
        if path in LICENSES:
            if hashlib.sha256(data).hexdigest() != LICENSES[path]:
                found.append(f"{path}: the text differs from the reviewed copy")
            continue
        if folder := vendored(path):
            folders[folder].append(path)
            continue
        if path in GENERATED:
            continue
        if path in IMAGES:
            if not data.startswith(PNG_SIGNATURE):
                found.append(f"{path}: not a PNG image")
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            found.append(f"{path}: not UTF-8 text, so it cannot carry an SPDX header; "
                         "add a rule for this kind of file to tools/check.py")
            continue
        lines = [header_value(line, path) for line in text.splitlines()[:DECLARATION_LINES]]
        expected = f"{IDENTIFIER} {terms(path)}"
        for line in (COPYRIGHT, expected):
            if line not in lines[:HEADER_LINES]:
                found.append(f"{path}: the first {HEADER_LINES} lines lack '{line}'. For material "
                             "from elsewhere, keep its notices and add a rule to tools/check.py")
        for line in lines:
            if DECLARATION.match(line) and line != expected:
                found.append(f"{path}: also declares '{line}'")
    for folder, held in folders.items():
        if folder_digest(root, held) != VENDORED[folder]:
            found.append(f"{folder}: the files differ from the reviewed copies")
    return found


def main():
    root = Path(__file__).resolve().parents[1]
    listed = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        check=True, capture_output=True).stdout.decode().split("\0")
    # A deleted file stays listed until the deletion is staged.
    paths = sorted({path for path in listed if path and os.path.lexists(root / path)})
    found = problems(root, paths)
    for line in found:
        print(line, file=sys.stderr)
    if not found:
        print(f"check: {len(paths)} files keep the license rules")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
