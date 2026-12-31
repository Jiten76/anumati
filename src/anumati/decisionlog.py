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
is killed. It is a lock between processes on one machine. For more than one machine
the region needs keepers (:mod:`anumati.quorum`, decision 0027): with them, step 4 also
waits until a majority of the keepers has the batch on disk.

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
from typing import TYPE_CHECKING, Any

from anumati.check import CheckResult, Policy, RegionState, check, refuse_malformed, spend_entry
from anumati.grants import Registry
from anumati.limits import KNOWN
from anumati.receipt import seal, verify_leaf

if TYPE_CHECKING:
    from anumati.quorum import Quorum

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


def mark_after(before: str, digest: bytes) -> str:
    return hashlib.sha256(b"anumati.mark/0\x00" + bytes.fromhex(before) + digest).hexdigest()


def next_mark(before: str, text: bytes) -> str:
    """The name of a log up to and including this record. A gateway keeps the last one it was
    given, and a log that does not hold it is not the log that gateway was answered from."""
    return mark_after(before, hashlib.sha256(text).digest())


def whole_frame_after(data: bytes, off: int) -> bool:
    """Is there an undamaged record after the damage at ``off``? Then it is no cut-off write."""
    for at in range(off + 1, len(data) - HEADER.size):
        length, digest = HEADER.unpack_from(data, at)
        end = at + HEADER.size + length
        if 0 < length <= MAX_PAYLOAD and end <= len(data) and hashlib.sha256(data[at + HEADER.size:end]).digest() == digest:
            return True
    return False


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

def refuse_unrecordable(action: Mapping[str, Any]) -> None:
    """``ValueError`` for a call no receipt could hold. After this check, a failure to write is a failure of the log."""
    refuse_malformed(action)
    if action["rail"] not in KNOWN:  # check() has a deny for it, and neither receipt format has a place for that deny
        raise ValueError(f"rail must be one of {', '.join(KNOWN)}")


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
    bound: list[tuple[str, str]] = []
    for h in chain:
        g = reg.grants.get(h)
        if g is None:
            raise LogCorrupt(f"allowed receipt {receipt['receipt_id']} names grant {h}, which this region does not hold. "
                             "If loading that grant was refused (GrantRefused), the log itself may be intact: do not discard it, it holds what was spent (docs/durability.md)")
        bound.append((g.body["nonce"], h))
    human = reg.grants[chain[0]].grantor  # another person's number is another number (decision 0031)
    for nonce, h in bound:
        state.nonce_bindings.setdefault((human, nonce), h)
    state.ledger.append(spend_entry(action, chain, receipt["decided_at"]["t_us"]))


# ---------------------------------------------------------------- reading

@dataclass
class Recovery:
    records: int = 0
    allows: int = 0
    torn_bytes: int = 0
    torn_file: str | None = None
    good_length: int = 0
    marks: list[str] = field(default_factory=list, repr=False)
    digests: list[bytes] = field(default_factory=list, repr=False)  # the hash of each record, for the notaries
    where: dict[str, int] = field(default_factory=dict, repr=False)  # allowed action id -> its place in the file
    paid_by: dict[str, list[str]] = field(default_factory=dict, repr=False)  # the grant that paid -> its allowed action ids
    behind: str | None = None  # the file beside the log with records the keepers do not have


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
            # A write cut short has nothing whole behind it either: until 2026-12-28 one damaged
            # length in the middle passed for a torn tail, and all that followed was put aside.
            if (length > MAX_PAYLOAD and end <= n and not zero_tail(off)) or whole_frame_after(data, off):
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


def _find(into: Recovery | DecisionLog, receipt: Mapping[str, Any], at: int) -> None:
    if receipt["decision"] == "allow":
        into.where[receipt["action"]["action_id"]] = at
        into.paid_by.setdefault(receipt["delegation_chain"][-1], []).append(receipt["action"]["action_id"])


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
    at = 0
    for doc in docs:
        _replay(rep, doc, at, state, reg)
        at += HEADER.size + int(HEADER.unpack_from(data, at)[0])
    rep.good_length = good
    if torn and repair_torn:
        _put_aside_torn(path, data, good, level, rep)
    return rep


def _replay(rep: Recovery, doc: dict[str, Any], at: int, state: RegionState, reg: Registry) -> None:
    """One more record of the log, which begins at byte ``at``."""
    i = rep.records + 1
    if doc.get("schema") != SCHEMA or doc.get("seq") != i:
        raise LogCorrupt(f"record {i} has schema {doc.get('schema')!r} and seq {doc.get('seq')!r}")
    receipt = doc["receipt"]
    problems = verify_leaf(receipt)
    if problems:
        raise LogCorrupt(f"record {i}: {'; '.join(problems)}")
    if receipt["region"] != state.region:
        raise LogCorrupt(f"record {i} is from region {receipt['region']}, this log belongs to {state.region}")
    apply_receipt(receipt, state, reg)
    rep.digests.append(hashlib.sha256(payload_of(i, receipt)).digest())
    rep.marks.append(mark_after(rep.marks[-1] if rep.marks else "", rep.digests[-1]))
    rep.records += 1
    rep.allows += receipt["decision"] == "allow"
    _find(rep, receipt, at)


def _put_aside_torn(path: Path, data: bytes, good: int, level: str, rep: Recovery) -> None:
    rep.torn_bytes = len(data) - good
    side = path.with_name(f"{path.name}.torn-{good}")
    side.write_bytes(data[good:])
    with open(side, "rb+") as f:
        flush_fd(f.fileno(), level)
    with open(path, "rb+") as f:
        f.truncate(good)
        flush_fd(f.fileno(), level)
    rep.torn_file = str(side)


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


class Copy:
    """This machine's file, and the state it leads to, made the log the keepers hold (decisions 0027, 0032).

    :meth:`catch_up` takes the records that the quorum has read, again and again while this decider
    stands by, so that few are missing when it takes charge. If they turn out not to be the region's
    log, the state is built anew. The file is never deleted from: what differs is moved beside it."""

    def __init__(self, path: Path, fresh: Callable[[], RegionState], reg: Registry, level: str, quorum: Quorum) -> None:
        self.path, self.fresh, self.reg, self.level, self.quorum = Path(path), fresh, reg, level, quorum
        self.path.parent.mkdir(parents=True, exist_ok=True)
        existed = self.path.exists()
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        self.behind: str | None = None
        try:
            _own(self.fd, self.path)  # before the first read: a torn tail may be one that the owner is still writing
            if not existed:
                flush_fd(self.fd, level)
                _flush_dir(self.path, level)
            self._again()
        except BaseException:
            os.close(self.fd)
            raise

    def _again(self) -> None:
        """Back to no record at all. The file stays as it is, to be compared with what comes."""
        self.anew, self.state, self.rep = self.quorum.anew, self.fresh(), Recovery()
        data = self.path.read_bytes()
        docs, good, torn = read_frames(data)
        if torn:
            _put_aside_torn(self.path, data, good, self.level, self.rep)
        self.mine: list[bytes] = []  # records of the file that are not compared yet, the next one last
        off = 0
        for _ in docs:
            length = int(HEADER.unpack_from(data, off)[0])
            self.mine.append(data[off + HEADER.size:off + HEADER.size + length])
            off += HEADER.size + length
        self.had, self.size = len(docs), 0  # size: how much of the file is compared and right
        self.mine.reverse()

    def _cut(self) -> None:
        """This file goes on otherwise than the region's log: move that part aside."""
        n = 0
        while (aside := self.path.with_name(f"{self.path.name}.aside-{self.size}-{n}")).exists():
            n += 1
        with open(self.path, "rb") as f, open(aside, "xb") as to:
            f.seek(self.size)
            to.write(f.read())
            to.flush()
            flush_fd(to.fileno(), self.level)
        _flush_dir(self.path, self.level)
        os.ftruncate(self.fd, self.size)
        self.mine, self.behind = [], str(aside)

    def behind_the_quorum(self) -> int:
        """How many records were read and are not in this state yet."""
        return len(self.quorum.records) - (self.rep.records if self.anew == self.quorum.anew else 0)

    def catch_up(self) -> None:
        """Take every record that was read and is not here yet."""
        if self.anew != self.quorum.anew:
            self._again()
        add = []
        for _, text in self.quorum.records[self.rep.records:]:
            if self.mine and self.mine[-1] == text:
                self.mine.pop()
            else:
                if self.mine:
                    self._cut()
                add.append(frame(text))
            self._apply(text)
        if add:
            data = b"".join(add)
            if os.write(self.fd, data) != len(data):
                raise LogFailed("short write")
            flush_fd(self.fd, self.level)

    def _apply(self, text: bytes) -> None:
        _replay(self.rep, json.loads(text), self.size, self.state, self.reg)
        self.size += HEADER.size + len(text)

    def take_charge(self, first: bool) -> None:
        """Records here that follow the keepers' last one are kept: they were decided on exactly that
        log, and counting a payment nobody was told of is safe where forgetting one is not."""
        self.quorum.take_charge()
        if self.had and not self.quorum.records and not first:
            raise LogCorrupt(f"the keepers are empty and {self.path} holds {self.had} decisions. If these keepers are new, "
                             "start once with --first-start; if they lost their disks, find out why before you do")
        self.catch_up()
        while self.mine:
            text = self.mine.pop()
            self.quorum.add(text)
            self._apply(text)
        self.rep.good_length, self.rep.behind = self.size, self.behind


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
    marks: list[str] = field(default_factory=list, repr=False)
    digests: list[bytes] = field(default_factory=list, repr=False)
    flushed: int = 0  # records on this disk for certain
    quorum: Quorum | None = field(default=None, repr=False)
    where: dict[str, int] = field(default_factory=dict, repr=False)
    paid_by: dict[str, list[str]] = field(default_factory=dict, repr=False)
    size: int = 0
    # Test hook: called with a point name and the frame about to be written.
    # The crash harness uses it to kill the process at exact points.
    failpoint: Callable[[str, bytes], None] | None = field(default=None, repr=False)

    @classmethod
    def of(cls, copy: Copy, first: bool = False) -> tuple[DecisionLog, Recovery]:
        """The region's log, which the keepers hold; the file is this machine's copy. ``NoMajority``
        if this decider is not in charge now: ask again."""
        copy.take_charge(first)
        copy.quorum.begin()
        rep = copy.rep
        return cls(path=copy.path, level=copy.level, seq=rep.records, fd=copy.fd, marks=rep.marks, digests=rep.digests, flushed=rep.records,
                   quorum=copy.quorum, where=rep.where, paid_by=rep.paid_by, size=copy.size), rep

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
            if rep.records:
                flush_fd(fd, level)  # the last ones may have been written and not flushed before a crash
            if not existed:
                flush_fd(fd, level)
                _flush_dir(path, level)
        except BaseException:
            os.close(fd)
            raise
        return cls(path=path, level=level, seq=rep.records, fd=fd, marks=rep.marks, digests=rep.digests, flushed=rep.records,
                   where=rep.where, paid_by=rep.paid_by, size=os.path.getsize(path)), rep

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def append(self, receipt: Mapping[str, Any]) -> None:
        if self.failed:
            raise LogFailed(self.failed)
        if os.getpid() != self.owner:  # a forked child shares the open file, and with it the lock
            raise LogFailed(f"the log belongs to process {self.owner}")
        text = payload_of(self.seq + 1, receipt)
        data = frame(text)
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
        _find(self, receipt, self.size)
        self.size += len(data)
        self.digests.append(hashlib.sha256(text).digest())
        self.marks.append(mark_after(self.marks[-1] if self.marks else "", self.digests[-1]))
        if self.quorum:
            self.quorum.add(text)
        if self.failpoint:
            self.failpoint("after_write", data)

    def secured(self) -> int:
        """How many records can no longer be lost: only those may be shown outside."""
        return min(self.quorum.secured(), len(self.marks)) if self.quorum else self.flushed

    def allowed(self, action_id: str) -> dict[str, Any] | None:
        """The receipt of an earlier allow, read back from the file."""
        at = self.where.get(action_id)
        if at is None:
            return None
        with open(self.path, "rb") as f:
            f.seek(at)
            length, digest = HEADER.unpack(f.read(HEADER.size))
            text = f.read(length)
        if hashlib.sha256(text).digest() != digest:
            raise LogCorrupt(f"the record at byte {at} changed since it was written")
        receipt: dict[str, Any] = json.loads(text)["receipt"]
        return receipt

    def commit(self) -> None:
        if self.failed:
            raise LogFailed(self.failed)
        if not self.pending:
            return
        if self.quorum:
            self.quorum.send()  # the keepers write while this disk does
        try:
            flush_fd(self.fd, self.level)
        except OSError as e:
            self.failed = f"flush failed: {e}"
            raise LogFailed(self.failed) from e
        if self.quorum:
            try:
                self.quorum.wait()
            except Exception as e:
                self.failed = f"not secured: {e}"
                raise
        self.pending, self.flushed = 0, self.seq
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
            refuse_unrecordable(action)
        out: list[dict[str, Any]] = []
        for action, now_us in items:
            result = check(action, now_us, state, reg, policy)
            receipt = seal(receipt_body(action, result, now_us, state))
            self.append(receipt)
            apply_receipt(receipt, state, reg)
            out.append(receipt)
        self.commit()
        return out
