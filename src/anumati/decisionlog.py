"""The durable decision log: no answer leaves a region before its receipt is on disk.

Everything ``record()`` changes in a region's state (the spend ledger, the set of
decided action ids, the single-use nonce bindings) used to live only in memory.
A crash lost it, and on restart the region would allow what it had already
allowed: caps could be exceeded, a replayed action id or a reused nonce could
pass. This module closes that gap.

**The receipt is the log record.** Every decision, allow or deny, already
produces a sealed receipt holding everything the state change needs: the
delegation chain, the action (id, amount, market), the decision and the
decision time. The log stores receipts, in decision order, and nothing else.
Recovery rebuilds the region state by applying each logged receipt with
:func:`apply_receipt`, the same function the live path uses, so the live state
and the recovered state cannot drift apart.

**Write-ahead order** (:meth:`DecisionLog.decide`):

1. ``check()`` decides; the receipt is sealed.
2. The receipt is appended to the log file (one ``write`` of one frame).
3. The state is updated from the receipt, so later decisions in the same batch
   see it.
4. Once per batch, the log is flushed to stable storage (``commit``).
5. Only then are the answers released to the callers.

If the process dies anywhere before step 5, no caller has an answer, and the
decisions either reached the log (recovery restores them) or did not (they never
happened). A caller that retries the same action id after a crash gets
``replayed`` if the first attempt reached the log: never a second allow.

**Flush levels.** ``full`` uses ``F_FULLFSYNC`` on macOS (``fsync`` there does not
flush the drive's own cache) and ``fdatasync`` elsewhere. ``os`` uses plain
``fsync``: it survives a process crash, not a power cut on macOS. ``none`` skips
the flush; it exists only so the benchmark can show what the flush costs. If a
flush fails the log refuses all further writes: after a failed ``fsync`` the
kernel may have dropped the dirty pages, so retrying could report success for
data that is gone. The region must restart and recover.

**Frame format.** ``u32 big-endian payload length || 32-byte SHA-256 of payload
|| payload``, where payload is JSON (sorted keys, no spaces) of ``{"schema", "seq",
"receipt"}``. On open:

* a final frame that is short, or whose hash does not match and that runs to the
  end of the file, is a **torn tail** from a write cut off mid-way. Its bytes are
  copied to a side file (``<log>.torn-<offset>``), then the log is truncated to
  the last good frame and the truncation flushed. A tail of zero bytes counts as
  torn too: some filesystems leave one after a power cut;
* a bad frame followed by more data, a sequence gap, a receipt whose leaf hash
  does not match its body, or a receipt from another region is **corruption**.
  The region refuses to start (:class:`LogCorrupt`). It never skips a record.

**One writer.** A region's log has one owner. :meth:`DecisionLog.open` takes an
exclusive lock on the file before it reads a byte, and a second opener, in this
process or another, is refused (:class:`LogInUse`) and changes nothing, not even a
torn tail. Two writers would each allow the same action and leave a log that no
region can start on. The operating system drops the lock when the owner exits or
is killed. It is a lock between processes on one machine: it does not stop a
second machine with its own copy of the log.

What this does not cover is listed in ``docs/durability.md``.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import struct
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from anumati.check import CheckResult, Policy, RegionState, check, refuse_malformed, spend_entry
from anumati.grants import Registry
from anumati.receipt import seal, verify_leaf

SCHEMA = "anumati.decision-log/0"
HEADER = struct.Struct(">I32s")
MAX_PAYLOAD = 1 << 24
LEVELS = ("full", "os", "none")


class LogCorrupt(Exception):
    """The log cannot be trusted. The region must not start on it."""


class LogFailed(Exception):
    """A write or flush failed. The log refuses all further writes."""


class LogInUse(Exception):
    """Another writer owns this log, or the lock could not be taken. The region must not start on it."""


def frame(payload: bytes) -> bytes:
    return HEADER.pack(len(payload), hashlib.sha256(payload).digest()) + payload


def payload_of(seq: int, receipt: Mapping[str, Any]) -> bytes:
    # Plain JSON, not the canonical encoding: the frame hash covers these exact
    # bytes, and recovery re-checks each receipt's own leaf hash, which is computed
    # over the canonical encoding of its body. Re-validating the whole receipt here
    # cost a quarter of a decision's time.
    return json.dumps({"schema": SCHEMA, "seq": seq, "receipt": receipt}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def flush_fd(fd: int, level: str) -> None:
    if level == "none":
        return
    if level == "full":
        if sys.platform == "darwin":
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
        elif hasattr(os, "fdatasync"):
            os.fdatasync(fd)
        else:
            os.fsync(fd)
        return
    os.fsync(fd)


def _flush_dir(path: Path, level: str) -> None:
    if level == "none":
        return
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        flush_fd(dfd, "os")  # F_FULLFSYNC is for files; fsync records the directory entry
    finally:
        os.close(dfd)


# ---------------------------------------------------------------- state from receipts

def apply_receipt(receipt: Mapping[str, Any], state: RegionState, reg: Registry) -> None:
    """Apply one decision to region state. The live path and recovery both use this.

    Every decision marks its action id as decided. An allow also adds one ledger
    entry and binds the nonce of every hop in its chain. The nonces come from the
    registry by grant hash: an allowed chain names only grants the region held.
    """
    action = receipt["action"]
    state.decided_action_ids.add(action["action_id"])
    if receipt["decision"] != "allow":
        return
    chain = tuple(receipt["delegation_chain"])
    for h in chain:
        g = reg.grants.get(h)
        if g is None:
            raise LogCorrupt(f"allowed receipt {receipt['receipt_id']} names grant {h}, which this region does not hold. "
                             "If loading that grant was refused (GrantRefused), the log itself may be intact: do not discard it, it holds what was spent (docs/durability.md)")
        state.nonce_bindings.setdefault(g.body["nonce"], h)
    state.ledger.append(spend_entry(action, chain, receipt["decided_at"]["t_us"]))


# ---------------------------------------------------------------- reading

@dataclass
class Recovery:
    records: int = 0
    allows: int = 0
    torn_bytes: int = 0
    torn_file: str | None = None
    good_length: int = 0


def read_frames(data: bytes) -> tuple[list[dict[str, Any]], int, bool]:
    """Parse frames. Returns (payload docs, length of the good prefix, whether a torn tail follows it).

    Raises LogCorrupt for a bad frame with more data after it.
    """
    docs: list[dict[str, Any]] = []
    off = 0
    n = len(data)

    def zero_tail(at: int) -> bool:  # some filesystems leave a zero-filled tail after a power cut
        return data.count(b"\x00", at) == n - at

    while off < n:
        if n - off < HEADER.size:
            return docs, off, True
        length, digest = HEADER.unpack_from(data, off)
        end = off + HEADER.size + length
        if length > MAX_PAYLOAD or end > n:
            # A declared length past the end of the file is a write cut short,
            # unless the length itself is absurd and data follows that a real frame would cover.
            if length > MAX_PAYLOAD and end <= n and not zero_tail(off):
                raise LogCorrupt(f"frame at byte {off} declares {length} bytes")
            return docs, off, True
        body = data[off + HEADER.size:end]
        if hashlib.sha256(body).digest() != digest:
            if end == n or zero_tail(off):
                return docs, off, True
            raise LogCorrupt(f"frame at byte {off} fails its hash and {n - end} bytes follow it")
        try:
            doc = json.loads(body)
        except ValueError as e:
            raise LogCorrupt(f"frame at byte {off} has a matching hash but is not JSON: {e}") from e
        docs.append(doc)
        off = end
    return docs, off, False


def recover(path: Path, state: RegionState, reg: Registry, level: str = "full", repair_torn: bool = True) -> Recovery:
    """Rebuild ``state`` from the log at ``path``; repair a torn tail; refuse corruption.

    ``repair_torn=False`` exists only for the crash harness's weakened run: it
    leaves the torn bytes in place, so the next append lands after them.
    """
    rep = Recovery()
    if not path.exists():
        return rep
    data = path.read_bytes()
    docs, good, torn = read_frames(data)
    for i, doc in enumerate(docs, start=1):
        if doc.get("schema") != SCHEMA or doc.get("seq") != i:
            raise LogCorrupt(f"record {i} has schema {doc.get('schema')!r} and seq {doc.get('seq')!r}")
        receipt = doc["receipt"]
        problems = verify_leaf(receipt)
        if problems:
            raise LogCorrupt(f"record {i}: {'; '.join(problems)}")
        if receipt["region"] != state.region:
            raise LogCorrupt(f"record {i} is from region {receipt['region']}, this log belongs to {state.region}")
        apply_receipt(receipt, state, reg)
        rep.records += 1
        rep.allows += receipt["decision"] == "allow"
    rep.good_length = good
    if torn and repair_torn:
        rep.torn_bytes = len(data) - good
        side = path.with_name(f"{path.name}.torn-{good}")
        side.write_bytes(data[good:])
        with open(side, "rb+") as f:
            flush_fd(f.fileno(), level)
        with open(path, "rb+") as f:
            f.truncate(good)
            flush_fd(f.fileno(), level)
        rep.torn_file = str(side)
    return rep


# ---------------------------------------------------------------- writing

def _own(fd: int, path: Path) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as e:
        raise LogInUse(f"{path} is open in another writer") from e
    except OSError as e:
        raise LogInUse(f"{path} could not be locked: {e}") from e
    try:
        named = os.stat(path)
    except FileNotFoundError as e:
        raise LogInUse(f"{path} was removed while it was being opened") from e
    if not os.path.samestat(os.fstat(fd), named):
        raise LogInUse(f"{path} was replaced while it was being opened")


@dataclass
class DecisionLog:
    """One region's log. Single writer: the file is locked while it is open."""

    path: Path
    level: str = "full"
    seq: int = 0
    fd: int = -1
    owner: int = field(default_factory=os.getpid)
    failed: str | None = None
    pending: int = 0
    flushes: int = 0
    # Test hook: called with a point name and the frame about to be written.
    # The crash harness uses it to kill the process at exact points.
    failpoint: Callable[[str, bytes], None] | None = field(default=None, repr=False)

    @classmethod
    def open(cls, path: Path, state: RegionState, reg: Registry, level: str = "full", repair_torn: bool = True) -> tuple[DecisionLog, Recovery]:
        if level not in LEVELS:
            raise ValueError(f"flush level {level!r} is not one of {LEVELS}")
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        existed = path.exists()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            _own(fd, path)  # before the first read: recovery may truncate a tail that the owner is still writing
            rep = recover(path, state, reg, level, repair_torn)
            if not existed:
                flush_fd(fd, level)
                _flush_dir(path, level)
        except BaseException:
            os.close(fd)
            raise
        return cls(path=path, level=level, seq=rep.records, fd=fd), rep

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def append(self, receipt: Mapping[str, Any]) -> None:
        if self.failed:
            raise LogFailed(self.failed)
        if os.getpid() != self.owner:  # a forked child shares the open file, and with it the lock
            raise LogFailed(f"the log belongs to process {self.owner}")
        data = frame(payload_of(self.seq + 1, receipt))
        if self.failpoint:
            self.failpoint("before_write", data)
        try:
            written = os.write(self.fd, data)
        except OSError as e:
            self.failed = f"write failed: {e}"
            raise LogFailed(self.failed) from e
        if written != len(data):
            self.failed = f"short write: {written} of {len(data)} bytes"
            raise LogFailed(self.failed)
        self.seq += 1
        self.pending += 1
        if self.failpoint:
            self.failpoint("after_write", data)

    def commit(self) -> None:
        if self.failed:
            raise LogFailed(self.failed)
        if not self.pending:
            return
        try:
            flush_fd(self.fd, self.level)
        except OSError as e:
            self.failed = f"flush failed: {e}"
            raise LogFailed(self.failed) from e
        self.pending = 0
        self.flushes += 1
        if self.failpoint:
            self.failpoint("after_commit", b"")

    def decide(self, items: Sequence[tuple[Mapping[str, Any], int]], state: RegionState, reg: Registry,
               policy: Policy, receipt_body: Callable[[Mapping[str, Any], CheckResult, int, RegionState], dict[str, Any]]) -> list[dict[str, Any]]:
        """Decide a batch with one flush. Returns the receipts only after they are on stable storage.

        ``items`` is (action, now_us) pairs in arrival order. Each decision sees
        the state left by the ones before it, exactly as if decided one by one.
        A malformed call is refused (``ValueError``) before any of the batch is decided.
        """
        for action, _ in items:
            refuse_malformed(action)
        out: list[dict[str, Any]] = []
        for action, now_us in items:
            result = check(action, now_us, state, reg, policy)
            receipt = seal(receipt_body(action, result, now_us, state))
            self.append(receipt)
            apply_receipt(receipt, state, reg)
            out.append(receipt)
        self.commit()
        return out
