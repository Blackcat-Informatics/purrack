# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Write the life of a synthetic did:plc account as JSON to standard output.

The result is crates/purrack-identity/tests/fixture/account.json.

One owner creates an account, moves it, changes its handle, loses it to its host
and recovers it. The keys follow from the public seeds below and protect nothing.
The signatures are ECDSA with the nonces of RFC 6979, so every run gives the same
text. This arithmetic is not constant in time and is for test data alone.
"""

import base64
import hashlib
import hmac
import json
import sys

START = 1767225600  # 2026-01-01T00:00:00Z
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class Curve:
    """A short Weierstrass curve whose field prime is 3 modulo 4."""

    def __init__(self, codec, p, a, order, generator):
        self.codec, self.p, self.a, self.order = bytes.fromhex(codec), p, a, order
        self.generator = generator

    def add(self, left, right):
        if left is None or right is None:
            return left or right
        (x1, y1), (x2, y2), p = left, right, self.p
        if x1 == x2 and (y1 + y2) % p == 0:
            return None
        if left == right:
            slope = (3 * x1 * x1 + self.a) * pow(2 * y1, -1, p) % p
        else:
            slope = (y2 - y1) * pow(x2 - x1, -1, p) % p
        x3 = (slope * slope - x1 - x2) % p
        return x3, (slope * (x1 - x3) - y1) % p

    def multiply(self, scalar, point):
        result = None
        while scalar:
            if scalar & 1:
                result = self.add(result, point)
            point = self.add(point, point)
            scalar >>= 1
        return result


P256 = Curve(
    "8024", 2**256 - 2**224 + 2**192 + 2**96 - 1, -3,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5))
K256 = Curve(
    "e701", 2**256 - 2**32 - 977, 0,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8))


class Key:
    """A key pair that follows from a public seed."""

    def __init__(self, curve, seed):
        self.curve = curve
        digest = hashlib.sha256(seed.encode()).digest()
        self.secret = int.from_bytes(digest, "big") % (curve.order - 1) + 1
        x, y = curve.multiply(self.secret, curve.generator)
        number = int.from_bytes(
            curve.codec + bytes([2 + y % 2]) + x.to_bytes(32, "big"), "big")
        self.multikey = ""
        while number:
            number, digit = divmod(number, 58)
            self.multikey = BASE58[digit] + self.multikey
        self.multikey = f"z{self.multikey}"
        self.did = f"did:key:{self.multikey}"

    def sign(self, message):
        """Return r and s, with s in the lower half of its range."""
        order = self.curve.order
        digest = hashlib.sha256(message).digest()
        number = int.from_bytes(digest, "big")
        for nonce in self.nonces((number % order).to_bytes(32, "big")):
            r = self.curve.multiply(nonce, self.curve.generator)[0] % order
            s = pow(nonce, -1, order) * (number + r * self.secret) % order
            if r and s:
                return r.to_bytes(32, "big") + min(s, order - s).to_bytes(32, "big")

    def nonces(self, digest):
        """Yield the candidates of RFC 6979, section 3.2, with SHA-256."""
        def mac(key, *parts):
            return hmac.new(key, b"".join(parts), hashlib.sha256).digest()

        state, value = bytes(32), b"\x01" * 32
        for mark in (b"\x00", b"\x01"):
            state = mac(state, value, mark, self.secret.to_bytes(32, "big"), digest)
            value = mac(state, value)
        while True:
            value = mac(state, value)
            nonce = int.from_bytes(value, "big")
            if 0 < nonce < self.curve.order:
                yield nonce
            state = mac(state, value, b"\x00")
            value = mac(state, value)


class Link(bytes):
    """The binary form of a content identifier."""


def link(content):
    """Return the identifier of these DRISL bytes."""
    return Link(b"\x01\x71\x12\x20" + hashlib.sha256(content).digest())


def cbor(value):
    """Return the DRISL bytes of null, a natural number below 65536, text, bytes,
    a link, a list or a dictionary."""
    def head(major, length):
        if length < 24:
            return bytes([major << 5 | length])
        size = 1 if length < 256 else 2
        return bytes([major << 5 | 23 + size]) + length.to_bytes(size, "big")

    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        return head(0, value)
    if isinstance(value, Link):
        return b"\xd8\x2a" + cbor(b"\x00" + value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(map(cbor, value))
    pairs = sorted((cbor(name), cbor(item)) for name, item in value.items())
    return head(5, len(pairs)) + b"".join(name + item for name, item in pairs)


def base32(data):
    return base64.b32encode(data).decode().rstrip("=").lower()


OWNER = Key(P256, "purrack fixture: recovery key of the owner")
OLD_HOST = Key(K256, "purrack fixture: rotation key of the old host")
NEW_HOST = Key(K256, "purrack fixture: rotation key of the new host")
OLD_SIGNING = Key(K256, "purrack fixture: signing key at the old host")
NEW_SIGNING = Key(P256, "purrack fixture: signing key at the new host")
SAFE_SIGNING = Key(K256, "purrack fixture: signing key after the recovery")
KEM = Key(P256, "purrack fixture: key for Spaces")

# What happened, the entry that it follows, the signer, the hours since the
# start, the entry's end, the rotation keys, the signing key, the handle and the
# host.
STORY = [
    ("The owner creates the account at the old host.",
     None, OWNER, 0, False, [OWNER, OLD_HOST], OLD_SIGNING, "tom.test", "old.test"),
    ("The owner moves the account to the new host.",
     0, OWNER, 100, False, [OWNER, NEW_HOST], NEW_SIGNING, "tom.test", "new.test"),
    ("The new host changes the handle on request.",
     1, NEW_HOST, 200, False, [OWNER, NEW_HOST], NEW_SIGNING, "kit.test", "new.test"),
    ("The new host shuts the owner out.",
     2, NEW_HOST, 300, True, [NEW_HOST], NEW_SIGNING, "kit.test", "bad.test"),
    ("The owner recovers the account at a safe host.",
     2, OWNER, 340, False, [OWNER], SAFE_SIGNING, "kit.test", "safe.test"),
]


# What was looked up, the entry whose document claims the handle, the TXT records,
# the HTTPS response and the result. Null stands for no answer, and "{did}" for
# the DID of the account.
STRANGER = "did:web:stranger.test"
LOOKUPS = [
    ("DNS names the account.",
     0, ["v=spf1 -all", "did={did}"], (404, ""), "confirmed"),
    ("HTTPS names the account, and DNS names none.",
     1, [], (200, "{did}\n"), "confirmed"),
    ("The two ways contradict each other, and DNS wins.",
     2, ["did={did}"], (200, STRANGER), "confirmed"),
    ("The handle belongs to another account now.",
     2, [f"did={STRANGER}"], (200, STRANGER), "reassigned"),
    ("DNS names two accounts.",
     2, ["did={did}", f"did={STRANGER}"], (200, "{did}"), "ambiguous"),
    ("Neither way names an account.",
     2, [], (404, ""), "absent"),
    ("The resolver is down, and the web server fails.",
     2, None, (503, ""), "unresolved"),
    ("No server answers.",
     2, None, None, "unresolved"),
]


def lookup(did, step):
    """Return one recorded lookup of the handle that an entry claims."""
    event, claimed, txt, https, result = step
    return {
        "event": event,
        "claimedBy": claimed,
        "handle": STORY[claimed][7],
        "txt": txt and [record.format(did=did) for record in txt],
        "https": https and {"status": https[0], "body": https[1].format(did=did)},
        "result": result,
    }


def entry(did, cids, step):
    """Return one entry of the audit log with its story and its DID document."""
    event, previous, signer, hours, undone, rotation, signing, handle, host = step
    operation = {
        "type": "plc_operation",
        "rotationKeys": [key.did for key in rotation],
        "verificationMethods": {"atproto": signing.did, "atproto_kem": KEM.did},
        "alsoKnownAs": [f"at://{handle}"],
        "services": {"atproto_pds": {
            "type": "AtprotoPersonalDataServer", "endpoint": f"https://{host}"}},
        "prev": None if previous is None else cids[previous],
    }
    message = cbor(operation)
    signature = base64.urlsafe_b64encode(signer.sign(message)).decode().rstrip("=")
    operation["sig"] = signature
    digest = hashlib.sha256(cbor(operation)).digest()
    did = did or f"did:plc:{base32(digest)[:24]}"
    cids.append("b" + base32(link(cbor(operation))))
    day, hour = divmod(hours, 24)
    methods = [("atproto", signing), ("atproto_kem", KEM)]
    return did, {
        "event": event,
        "signer": signer.did,
        "signature": signer.sign(message).hex(),
        "messageSha256": hashlib.sha256(message).hexdigest(),
        "document": {
            "@context": ["https://www.w3.org/ns/did/v1",
                         "https://w3id.org/security/multikey/v1"],
            "id": did,
            "alsoKnownAs": operation["alsoKnownAs"],
            "verificationMethod": [
                {"id": f"{did}#{name}", "type": "Multikey", "controller": did,
                 "publicKeyMultibase": key.multikey} for name, key in methods],
            "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer",
                         "serviceEndpoint": f"https://{host}"}],
        },
        "log": {
            "did": did, "operation": operation, "cid": cids[-1], "nullified": undone,
            "createdAt": f"2026-01-{day + 1:02}T{hour:02}:00:00.000Z",
        },
    }


def fixture():
    did, cids, entries = None, [], []
    for step in STORY:
        did, item = entry(did, cids, step)
        entries.append(item)
    return {
        "license": ["SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.",
                    "SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"],
        "note": "Synthetic data. The keys follow from public seeds and protect nothing.",
        "did": did,
        "start": START * 1000,
        "entries": entries,
        "lookups": [lookup(did, step) for step in LOOKUPS],
    }


def text():
    """Return the fixture as the repository holds it."""
    return json.dumps(fixture(), indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    sys.stdout.write(text())
