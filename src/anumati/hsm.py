"""The PKCS#11 side of key custody (M14, decision 0021). Only the signer process and token setup use this.

Each key has its own token, so each has its own PIN. The key pair is made inside the token, marked
sensitive, not extractable and not modifiable. There is no import and no backup.

The PKCS#11 library is named by ``ANUMATI_PKCS11_MODULE``, or is SoftHSM built as ``docs/custody.md``
says. SoftHSM is software: it shows the interface working, not that a key is safe.
"""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[2]
MODULE_ENV = "ANUMATI_PKCS11_MODULE"
MARK = "anumati-journal-started"
ED25519_OID = "1.3.101.112"
_ULONG = ctypes.c_ulong


class TokenError(Exception):
    """The token is missing, locked, or holds a key that breaks the custody rules."""


def module_path() -> Path:
    return Path(os.environ.get(MODULE_ENV) or ROOT / "build" / "softhsm" / "prefix" / "lib" / "softhsm" / "libsofthsm2.so")


def available() -> bool:
    try:
        import pkcs11  # noqa: F401
    except ImportError:
        return False
    return module_path().is_file()


def _init_token(label: str, so_pin: str, pin: str) -> None:
    """Initialize one free slot. python-pkcs11 cannot, so these calls go to the library's own C functions."""
    lib = ctypes.CDLL(str(module_path()))

    def call(name: str, *args: Any) -> None:
        fn = getattr(lib, name)
        fn.restype = _ULONG
        rv = fn(*args)
        if rv:
            raise TokenError(f"{name} failed with 0x{rv:x}")

    so, user = so_pin.encode(), pin.encode()
    call("C_Initialize", None)
    try:
        n = _ULONG()
        call("C_GetSlotList", ctypes.c_ubyte(1), None, ctypes.byref(n))
        slots = (_ULONG * n.value)()
        call("C_GetSlotList", ctypes.c_ubyte(1), slots, ctypes.byref(n))
        slot = _ULONG(slots[n.value - 1])  # SoftHSM keeps its one free slot last
        info = (ctypes.c_ubyte * 512)()
        call("C_GetTokenInfo", slot, info)
        if int.from_bytes(bytes(info[96:96 + ctypes.sizeof(_ULONG)]), "little") & 0x400:  # CKF_TOKEN_INITIALIZED
            raise TokenError("no free slot: refusing to overwrite a token")
        call("C_InitToken", slot, so, _ULONG(len(so)), label.encode().ljust(32))
        session = _ULONG()
        call("C_OpenSession", slot, _ULONG(0x6), None, None, ctypes.byref(session))  # serial, read-write
        call("C_Login", session, _ULONG(0), so, _ULONG(len(so)))  # as security officer
        call("C_InitPIN", session, user, _ULONG(len(user)))
    finally:
        call("C_Finalize", None)


def _token(label: str) -> Any:
    import pkcs11
    from pkcs11.exceptions import PKCS11Error

    if not module_path().is_file():
        raise TokenError("the PKCS#11 library is missing")
    try:
        return pkcs11.lib(str(module_path())).get_token(token_label=label)
    except PKCS11Error as e:
        raise TokenError(f"no token {label}: {type(e).__name__}") from e


def library() -> str:
    """The library's own name for itself, so a report cannot name one that was not used."""
    import pkcs11

    lib = pkcs11.lib(str(module_path()))
    return f"{str(lib.manufacturer_id).strip()} {str(lib.library_description).strip()} {'.'.join(map(str, lib.library_version))}"


def create(label: str, so_pin: str, pin: str, weaken: str | None = None) -> str:
    """Make a token and its key. Returns the public key in hex. Refuses if the token exists.

    ``weaken`` makes a key that is "extractable" or "readable", and can be modified, on purpose:
    the run must show that such a key gets out and that the signer refuses it.
    """
    try:
        _token(label)
    except TokenError:
        pass
    else:
        raise TokenError(f"token {label} exists: refusing to overwrite it")
    import pkcs11

    pkcs11.lib(str(module_path())).finalize()  # the C calls below need the library to themselves
    _init_token(label, so_pin, pin)
    pkcs11.lib(str(module_path())).initialize()
    from pkcs11 import Attribute as A
    from pkcs11 import KeyType, Mechanism
    from pkcs11.util.ec import encode_named_curve_parameters

    if weaken not in (None, "extractable", "readable"):
        raise ValueError(weaken)
    with _token(label).open(rw=True, user_pin=pin) as s:
        curve = s.create_domain_parameters(KeyType.EC_EDWARDS, {A.EC_PARAMS: encode_named_curve_parameters(ED25519_OID)}, local=True)
        pub, _ = curve.generate_keypair(mechanism=Mechanism.EC_EDWARDS_KEY_PAIR_GEN, store=True, label=label, private_template={
            A.TOKEN: True, A.PRIVATE: True, A.SENSITIVE: weaken != "readable", A.EXTRACTABLE: weaken is not None, A.MODIFIABLE: weaken is not None})
        return bytes(pub[A.EC_POINT])[-32:].hex()


class TokenKey:
    """One private key, used inside its token. Refuses to open a key that could leave it."""

    def __init__(self, label: str, pin: str) -> None:
        from pkcs11 import Attribute as A
        from pkcs11 import ObjectClass
        from pkcs11.exceptions import PKCS11Error

        try:
            self._session = _token(label).open(rw=True, user_pin=pin)
            self._key = self._session.get_key(object_class=ObjectClass.PRIVATE_KEY, label=label)
            for flag, want in ((A.SENSITIVE, True), (A.EXTRACTABLE, False), (A.ALWAYS_SENSITIVE, True), (A.NEVER_EXTRACTABLE, True), (A.LOCAL, True)):
                if self._key[flag] is not want:
                    raise TokenError(f"the key breaks the custody rules: {flag.name} is {not want}")
            pub = self._session.get_key(object_class=ObjectClass.PUBLIC_KEY, label=label)
            self.public_hex = bytes(pub[A.EC_POINT])[-32:].hex()
            self._label = label
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.public_hex)).verify(self.sign(b"anumati.self-test/0\x00"), b"anumati.self-test/0\x00")
        except InvalidSignature as e:
            raise TokenError("the public key in the token does not match the private key") from e
        except PKCS11Error as e:
            raise TokenError(f"cannot open token {label}: {type(e).__name__}") from e

    def _marks(self) -> list[Any]:
        from pkcs11 import Attribute as A
        from pkcs11 import ObjectClass

        return list(self._session.get_objects({A.CLASS: ObjectClass.DATA, A.LABEL: MARK}))

    @property
    def started(self) -> bool:
        """True once a journal was ever begun for this key. Kept in the token, so a new journal cannot hide it."""
        return bool(self._marks())

    def mark_started(self) -> None:
        from pkcs11 import Attribute as A
        from pkcs11 import ObjectClass
        from pkcs11.exceptions import PKCS11Error

        try:
            if not self._marks():
                self._session.create_object({A.CLASS: ObjectClass.DATA, A.LABEL: MARK, A.TOKEN: True, A.PRIVATE: True, A.MODIFIABLE: False, A.VALUE: b"1"})
        except PKCS11Error as e:
            raise TokenError(f"the token did not record the journal: {type(e).__name__}") from e

    def sign(self, data: bytes) -> bytes:
        from pkcs11 import Mechanism
        from pkcs11.exceptions import PKCS11Error

        try:
            return bytes(self._key.sign(data, mechanism=Mechanism.EDDSA))
        except PKCS11Error as e:
            raise TokenError(f"the token did not sign: {type(e).__name__}") from e


def attack(label: str, pin: str, other_label: str) -> dict[str, str]:
    """What someone holding ``label``'s PIN gets when they try to take the key: "worked", or the token's own error."""
    from pkcs11 import Attribute as A
    from pkcs11 import KeyType, Mechanism, MechanismFlag, ObjectClass
    from pkcs11.exceptions import PKCS11Error

    out: dict[str, str] = {}
    with _token(label).open(rw=True, user_pin=pin) as s:
        key = s.get_key(object_class=ObjectClass.PRIVATE_KEY, label=label)

        def wrap() -> Any:
            kek = s.generate_key(KeyType.AES, 256, template={A.TOKEN: False, A.WRAP: True}, capabilities=MechanismFlag.WRAP)
            return kek.wrap_key(key, mechanism=Mechanism.AES_KEY_WRAP_PAD)

        def clear() -> Any:
            key[A.EXTRACTABLE] = True
            return key[A.EXTRACTABLE]

        tries: dict[str, Any] = {"read": lambda: key[A.VALUE], "wrap": wrap, "clear": clear, "copy": lambda: key.copy({A.EXTRACTABLE: True}),
                 "unhide": lambda: key.copy({A.SENSITIVE: False})}
        for name, f in tries.items():
            try:
                f()
                out[name] = "worked"
            except PKCS11Error as e:
                out[name] = type(e).__name__ if type(e) is not PKCS11Error else str(e)
    try:
        _token(other_label).open(user_pin=pin)
        out["other_pin"] = "worked"
    except PKCS11Error as e:
        out["other_pin"] = type(e).__name__
    return out
