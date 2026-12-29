# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Write two commits of a synthetic repository as JSON to standard output.

The result is crates/purrack-repo/tests/fixture/repository.json.

The account is the one of identity_fixture.py. It writes its first records at the
old host. After the move, the new host creates, updates and deletes some with
another signing key. This program builds each tree from the sorted records alone,
so it shares no method with the crate, which edits a tree in place.
"""

import hashlib
import json
import sys

import identity_fixture as identity
from identity_fixture import base32, cbor, link

NOTES = "test.purrack.note"
TID_DIGITS = "234567abcdefghijklmnopqrstuvwxyz"


def note(number, text):
    return f"{NOTES}/{number:02}", {"$type": NOTES, "number": number, "text": text}


PROFILE = "test.purrack.profile"

# What happened, the entry of the account's log that names the signing key, that
# key, the hours since the start, and the records written. Null is a deletion.
STORY = [
    ("The account writes its first records at the old host.",
     0, identity.OLD_SIGNING, 1,
     [(f"{PROFILE}/self", {"$type": PROFILE, "name": "Tom"})]
     # One record stands under two keys.
     + [(f"{NOTES}/{name}", {"$type": NOTES, "number": 0, "text": "Meow."})
        for name in ("first", "again")]
     + [note(number, f"Note {number}.") for number in range(24)]),
    ("The account changes its records at the new host.",
     1, identity.NEW_SIGNING, 101,
     [(f"{PROFILE}/self", {"$type": PROFILE, "name": "Kit"}), (f"{NOTES}/again", None)]
     + [(note(number, "")[0], None) for number in range(0, 24, 5)]
     + [note(number, "Edited.") for number in range(1, 24, 6)]
     + [note(number, f"Note {number}.") for number in range(30, 36)]),
]


def depth(path):
    """Return the number of leading pairs of zero bits in the digest of a path."""
    digest = int.from_bytes(hashlib.sha256(path.encode()).digest(), "big")
    return (256 - digest.bit_length()) // 2


def tree(records, layer, blocks):
    """Add the node of these sorted pairs to the blocks, each parent before its
    parts, and return its identifier."""
    place = len(blocks)
    parts, groups = [], [[]]
    for path, record in records:
        if depth(path) == layer:
            parts.append((path, link(record)))
            # The record stands between the subtrees at its sides.
            groups += [record, []]
        else:
            groups[-1].append((path, record))
    links = []
    for group in groups:
        if isinstance(group, bytes):
            blocks.append(group)
        else:
            links.append(tree(group, layer - 1, blocks) if group else None)
    entries, before = [], b""
    for (path, record), right in zip(parts, links[1:]):
        path = path.encode()
        shared = 0
        while shared < min(len(path), len(before)) and path[shared] == before[shared]:
            shared += 1
        entries.append({"p": shared, "k": path[shared:], "v": record, "t": right})
        before = path
    node = cbor({"l": links[0], "e": entries})
    blocks.insert(place, node)
    return link(node)


def car(root, blocks):
    """Return a CAR file with each block once."""
    def item(content):
        length, size = len(content), b""
        while length > 127:
            size += bytes([length & 127 | 128])
            length >>= 7
        return size + bytes([length]) + content

    once = dict.fromkeys(blocks)
    return item(cbor({"roots": [root], "version": 1})) + b"".join(
        item(link(block) + block) for block in once)


def tid(hours):
    number = (identity.START + hours * 3600) * 10**6 << 10
    return "".join(TID_DIGITS[number >> 5 * place & 31] for place in reversed(range(13)))


def fixture():
    account = identity.fixture()
    records, commits = {}, []
    for event, entry, signer, hours, writes in STORY:
        for path, record in writes:
            if record is None:
                del records[path]
            else:
                records[path] = cbor(record)
        blocks = []
        top = tree(sorted(records.items()), max(map(depth, records)), blocks)
        content = {"did": account["did"], "version": 3, "data": top,
                   "rev": tid(hours), "prev": None}
        message = cbor(content)
        commit = cbor(content | {"sig": signer.sign(message)})
        commits.append({
            "event": event,
            "document": account["entries"][entry]["document"],
            "signer": signer.did,
            "messageSha256": hashlib.sha256(message).hexdigest(),
            "signature": signer.sign(message).hex(),
            "rev": content["rev"],
            "data": "b" + base32(top),
            "commit": "b" + base32(link(commit)),
            "writes": [{"path": path, "record": record} for path, record in writes],
            "records": len(records),
            "car": car(link(commit), [commit, *blocks]).hex(),
        })
    return {"license": account["license"], "note": account["note"],
            "did": account["did"], "commits": commits}


def text():
    """Return the fixture as the repository holds it."""
    return json.dumps(fixture(), indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    sys.stdout.write(text())
