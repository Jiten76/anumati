"""Keys of a service's own, instead of the lab keys that anyone can derive (decision 0030).

Run: PYTHONPATH=src python3 -m anumati.keys FILE      writes a new private key, prints the public one

The file is readable by its owner only and an existing one is never overwritten. This is a key on
a disk: whoever runs that machine can use it. A key in a token is in ``docs/custody.md``.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from anumati.grants import harness_private_key


def new(path: Path) -> str:
    key = Ed25519PrivateKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key.private_bytes_raw().hex() + "\n")
        f.flush()
        os.fsync(f.fileno())
    return key.public_key().public_bytes_raw().hex()


def private(path: Path) -> Ed25519PrivateKey:
    if path.stat().st_mode & 0o077:
        raise SystemExit(f"{path}: others can read this key; chmod 600")
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(path.read_text().strip()))


def public(text: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(text))


def anyone_has(name: str, key: Ed25519PublicKey) -> bool:
    """Is this the lab key for that name? Its private half follows from the public source."""
    return key.public_bytes_raw() == harness_private_key(name).public_key().public_bytes_raw()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -m anumati.keys FILE")
    print(new(Path(sys.argv[1])))
