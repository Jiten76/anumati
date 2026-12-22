"""The few Ethereum primitives the x402 adapter needs, with no new dependency.

* Keccak-256 (the pre-NIST padding Ethereum uses; ``hashlib.sha3_256`` is a different function).
* secp256k1 public-key recovery and addresses, in plain Python. Recovery only
  handles public data (a digest and a signature), so speed and timing do not matter.
* Signing goes through ``cryptography`` (OpenSSL, deterministic RFC 6979 nonces),
  so a private key is never handled by the Python arithmetic here. The signature
  is normalised to low s and given the recovery byte Ethereum expects.
* EIP-712 hashing for USDC's ``TransferWithAuthorization`` (EIP-3009) and a little ABI encoding.

Checked against published vectors in ``tests/test_x402.py``: Keccak of the empty
string, the ERC-20 Transfer event topic, the address of private key 1, and the
EIP-712 specification's own "Ether Mail" example (digest and signature).
"""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature

# ---------------------------------------------------------------- Keccak-256

_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
    0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
    0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61), (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
_M64 = (1 << 64) - 1


def _rol(v: int, n: int) -> int:
    return ((v << n) | (v >> (64 - n))) & _M64 if n else v


def _keccak_f(a: list[list[int]]) -> list[list[int]]:
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    p = bytearray(data)
    p.append(0x01)
    while len(p) % rate:
        p.append(0)
    p[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(p), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(p[off + 8 * i: off + 8 * i + 8], "little")
        a = _keccak_f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


# ---------------------------------------------------------------- secp256k1

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
Point = tuple[int, int] | None


def _jdouble(p: tuple[int, int, int]) -> tuple[int, int, int]:
    x, y, z = p
    if y == 0:
        return 0, 1, 0
    s = 4 * x * y * y % P
    m = 3 * x * x % P
    nx = (m * m - 2 * s) % P
    return nx, (m * (s - nx) - 8 * pow(y, 4, P)) % P, 2 * y * z % P


def _jadd(p: tuple[int, int, int], q: tuple[int, int, int]) -> tuple[int, int, int]:
    if p[2] == 0:
        return q
    if q[2] == 0:
        return p
    z1s, z2s = p[2] * p[2] % P, q[2] * q[2] % P
    u1, u2 = p[0] * z2s % P, q[0] * z1s % P
    s1, s2 = p[1] * z2s * q[2] % P, q[1] * z1s * p[2] % P
    if u1 == u2:
        return _jdouble(p) if s1 == s2 else (0, 1, 0)
    h, r = (u2 - u1) % P, (s2 - s1) % P
    h2 = h * h % P
    h3 = h * h2 % P
    nx = (r * r - h3 - 2 * u1 * h2) % P
    return nx, (r * (u1 * h2 - nx) - s1 * h3) % P, h * p[2] * q[2] % P


def _affine(p: tuple[int, int, int]) -> Point:
    if p[2] == 0:
        return None
    zi = pow(p[2], -1, P)
    return p[0] * zi * zi % P, p[1] * zi * zi * zi % P


def _mul2(a: int, pa: tuple[int, int], b: int, pb: tuple[int, int]) -> Point:
    """a*pa + b*pb in one pass (Shamir's trick), Jacobian coordinates. Public inputs only."""
    j_a, j_b = (pa[0], pa[1], 1), (pb[0], pb[1], 1)
    j_ab = _jadd(j_a, j_b)
    out = (0, 1, 0)
    for i in range(max(a.bit_length(), b.bit_length()) - 1, -1, -1):
        out = _jdouble(out)
        bits = ((a >> i) & 1, (b >> i) & 1)
        if bits == (1, 1):
            out = _jadd(out, j_ab)
        elif bits == (1, 0):
            out = _jadd(out, j_a)
        elif bits == (0, 1):
            out = _jadd(out, j_b)
    return _affine(out)


def address_of_point(pt: tuple[int, int]) -> str:
    return "0x" + keccak256(pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big"))[-20:].hex()


def recover(digest: bytes, signature: str) -> str | None:
    """The lowercase address that produced a 65-byte r||s||v signature over ``digest``, or None."""
    try:
        raw = bytes.fromhex(signature[2:] if signature.startswith("0x") else signature)
    except ValueError:
        return None
    if len(raw) != 65 or len(digest) != 32:
        return None
    r, s, v = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:64], "big"), raw[64]
    if v in (27, 28):
        v -= 27
    if v not in (0, 1) or not (0 < r < N and 0 < s <= N // 2):  # low s only, as EIP-2 requires
        return None
    y2 = (pow(r, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return None
    if y & 1 != v:
        y = P - y
    z = int.from_bytes(digest, "big")
    r_inv = pow(r, -1, N)
    q = _mul2(s * r_inv % N, (r, y), (N - z) * r_inv % N, G)  # Q = r^-1 (sR - zG)
    return None if q is None else address_of_point(q)


def checksum(address: str) -> str:
    """EIP-55 mixed-case form of a 20-byte hex address."""
    a = address.lower().removeprefix("0x")
    h = keccak256(a.encode()).hex()
    return "0x" + "".join(c.upper() if c.isalpha() and int(h[i], 16) >= 8 else c for i, c in enumerate(a))


class KeySigner:
    """Signs 32-byte digests the way an Ethereum wallet does. The key stays inside OpenSSL."""

    def __init__(self, private_key: int) -> None:
        if not 0 < private_key < N:
            raise ValueError("private key out of range")
        self._key = ec.derive_private_key(private_key, ec.SECP256K1())
        nums = self._key.public_key().public_numbers()
        self.address = address_of_point((nums.x, nums.y))

    @classmethod
    def from_hex(cls, text: str) -> KeySigner:
        t = text.strip().removeprefix("0x")
        if len(t) != 64:
            raise ValueError("expected a 32-byte private key as 64 hex characters")
        return cls(int(t, 16))

    def sign(self, digest: bytes) -> str:
        if len(digest) != 32:
            raise ValueError("digest must be 32 bytes")
        der = self._key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()), deterministic_signing=True))
        r, s = decode_dss_signature(der)
        if s > N // 2:
            s = N - s
        rs = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        sig = "0x" + (rs + bytes([27])).hex()
        if recover(digest, sig) == self.address:
            return sig
        sig = "0x" + (rs + bytes([28])).hex()
        if recover(digest, sig) == self.address:
            return sig
        raise RuntimeError("could not find the recovery byte for a signature just made")


# ---------------------------------------------------------------- ABI and EIP-712

def word(v: int | str | bytes) -> bytes:
    """One 32-byte ABI word: an unsigned integer, a hex address or bytes32, or raw bytes up to 32."""
    if isinstance(v, int):
        return v.to_bytes(32, "big")
    if isinstance(v, str):
        return bytes.fromhex(v.removeprefix("0x")).rjust(32, b"\0")
    return v.rjust(32, b"\0")


def selector(signature: str) -> str:
    return "0x" + keccak256(signature.encode())[:4].hex()


def topic(signature: str) -> str:
    return "0x" + keccak256(signature.encode()).hex()


DOMAIN_TYPE = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
TRANSFER_WITH_AUTHORIZATION_TYPE = (
    "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
)


def domain_separator(name: str, version: str, chain_id: int, contract: str) -> bytes:
    return keccak256(keccak256(DOMAIN_TYPE.encode()) + keccak256(name.encode()) + keccak256(version.encode())
                     + word(chain_id) + word(contract))


def typed_digest(domain_sep: bytes, struct_hash: bytes) -> bytes:
    return keccak256(b"\x19\x01" + domain_sep + struct_hash)


def transfer_authorization_digest(domain_sep: bytes, auth: dict[str, str]) -> bytes:
    """EIP-3009 TransferWithAuthorization. Values are the decimal strings x402 carries."""
    struct = keccak256(keccak256(TRANSFER_WITH_AUTHORIZATION_TYPE.encode()) + word(auth["from"]) + word(auth["to"])
                       + word(int(auth["value"])) + word(int(auth["validAfter"])) + word(int(auth["validBefore"]))
                       + word(auth["nonce"]))
    return typed_digest(domain_sep, struct)
