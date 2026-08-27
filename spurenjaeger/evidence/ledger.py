"""One custodian's append-only, hash-chained stream of custody records.

The question a defence lawyer asks is never "is your tool clever" - it is
"how do you know nobody changed this". Commercial suites answer that inside a
black box. The answer here is meant to be checkable by someone who does not
trust the tool: every record carries the hash of the record before it, so
altering or removing any entry breaks every hash after it, and re-deriving
the chain needs nothing but a SHA-256 implementation and the file itself.

A ledger file is a **stream**: one writer, one chain, appended to and never
rewritten. That is a deliberate constraint rather than a limitation. Custody
belongs to a person, not to a machine, and a single file written by two
examiners at once is a corrupt file. Naming the writer in the file makes the
single-writer discipline structural instead of hoped for.

Several streams make up a case; see ``case.py`` for how they are bound
together, and why a second custodian's stream referencing yours is the thing
that turns tamper *evidence* into something closer to tamper proofing.

What a single stream gives you, precisely:

* tamper evidence - an edited stream fails verification and names the record
  it failed at
* ordering - a record cannot be back-dated into the middle of the chain
* binding - evidence items are pinned by content hash at registration time

What it does not give you on its own, and no lone file can: protection from
someone who rewrites the whole chain from a chosen point with a tool of their
own. That needs the head hash recorded somewhere they do not control - which
is exactly what a sibling stream's opening record does.

Storage is JSON Lines: one record per line, appended and fsynced, never
rewritten. A truncated final line (power loss mid-write) is detectable and
does not invalidate what came before.
"""

from __future__ import annotations

import getpass
import json
import os
import re
import socket
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .canonical import GENESIS_HASH, digest, file_digest

#: actions the tool itself writes; callers may use any other string
ACTION_STREAM_OPENED = "stream_opened"
ACTION_EVIDENCE_REGISTERED = "evidence_registered"
ACTION_EVIDENCE_VERIFIED = "evidence_verified"
ACTION_EVENTS_INGESTED = "events_ingested"
ACTION_FINDING = "finding"
ACTION_NOTE = "note"

#: characters allowed in the file name derived from a stream id
_UNSAFE = re.compile(r"[^A-Za-z0-9._@+-]")


class LedgerError(RuntimeError):
    """The ledger file is unusable, or an operation would corrupt it."""


def default_actor() -> str:
    """Who is operating the tool, as best the OS can say.

    Deliberately not authentication: it records what the system believed, and
    the ledger says so. Real attribution comes from the process around the
    tool, not from the tool trusting its own environment.
    """
    try:
        user = getpass.getuser()
    except Exception:  # no password database entry, e.g. in a container
        user = os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"
    return f"{user}@{socket.gethostname()}"


def stream_filename(stream_id: str) -> str:
    """File name for a stream. The id inside the file stays authoritative.

    A stream id is a person and a workstation, so it can contain anything a
    hostname can. The file name is a convenience for humans reading a
    directory listing; nothing reads identity back out of it.
    """
    return f"ledger-{_UNSAFE.sub('_', stream_id)}.jsonl"


@dataclass(slots=True, frozen=True)
class LedgerRecord:
    seq: int
    timestamp: str
    actor: str
    action: str
    data: dict[str, Any]
    prev: str
    hash: str

    def payload(self) -> dict[str, Any]:
        """The part that is hashed: everything except the hash itself."""
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "actor": self.actor,
            "action": self.action,
            "data": self.data,
            "prev": self.prev,
        }

    def computed_hash(self) -> str:
        return digest(self.payload())

    def to_dict(self) -> dict[str, Any]:
        return {**self.payload(), "hash": self.hash}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LedgerRecord":
        try:
            return cls(
                seq=int(data["seq"]),
                timestamp=str(data["timestamp"]),
                actor=str(data["actor"]),
                action=str(data["action"]),
                data=dict(data["data"]),
                prev=str(data["prev"]),
                hash=str(data["hash"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise LedgerError(f"malformed ledger record: {error}") from error


@dataclass(slots=True)
class Verification:
    """Outcome of walking one stream from its genesis record."""

    ok: bool
    records: int
    head: str
    #: sequence number where verification stopped, when it failed
    broken_at: int | None = None
    reason: str | None = None

    def summary(self) -> str:
        if self.ok:
            return f"{self.records} record(s) verified, head {self.head[:16]}"
        where = "?" if self.broken_at is None else str(self.broken_at)
        return f"FAILED at record {where}: {self.reason}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "records": self.records,
            "head": self.head,
            "broken_at": self.broken_at,
            "reason": self.reason,
            "summary": self.summary(),
        }


class Ledger:
    """One custodian's stream within a case: one file, append-only.

    Instances are cheap; the file on disk is the state. The head is re-read
    from the file on construction, so a process that opens an existing stream
    continues it correctly. Two processes appending to the *same* stream is
    the one thing that breaks it - which is why streams are named after their
    writer and a case keeps them in separate files.
    """

    def __init__(self, path: Path | str, actor: str | None = None,
                 stream_id: str | None = None) -> None:
        self.path = Path(path)
        self.actor = actor or default_actor()
        self._first: LedgerRecord | None = None
        self._seq, self._head = self._read_ends()
        #: the id inside the file wins; the argument only seeds a new stream
        self._stream_id = self._opening_field("stream_id") or stream_id or self.actor

    # -- identity ----------------------------------------------------------
    @property
    def stream_id(self) -> str:
        return self._stream_id

    @property
    def case_id(self) -> str | None:
        """The case this stream belongs to, or None if it is still empty."""
        return self._opening_field("case_id")

    @property
    def parent_stream(self) -> str | None:
        """The stream this one was branched from; None for the root stream."""
        return self._opening_field("parent_stream")

    @property
    def parent_head(self) -> str | None:
        """The parent's head at the moment this stream joined the case.

        This is the cross-link: the parent cannot rewrite its history before
        that point without this reference failing to resolve.
        """
        return self._opening_field("parent_head")

    @property
    def is_root(self) -> bool:
        return self._first is not None and self.parent_stream is None

    def _opening_field(self, name: str) -> Any:
        if self._first is None or self._first.action != ACTION_STREAM_OPENED:
            return None
        return self._first.data.get(name)

    # -- state -------------------------------------------------------------
    @property
    def head(self) -> str:
        """Hash of the last record - the value worth recording elsewhere."""
        return self._head

    @property
    def exists(self) -> bool:
        return self.path.exists()

    def __len__(self) -> int:
        return self._seq + 1

    def _read_ends(self) -> tuple[int, str]:
        last: LedgerRecord | None = None
        for record in self.records():
            if self._first is None:
                self._first = record
            last = record
        if last is None:
            return -1, GENESIS_HASH
        return last.seq, last.hash

    # -- reading -----------------------------------------------------------
    def records(self) -> Iterator[LedgerRecord]:
        """Every record in file order. Blank lines are skipped."""
        if not self.path.exists():
            return
        with self.path.open("r", encoding="utf-8") as handle:
            for lineno, line in enumerate(handle, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                except ValueError as error:
                    raise LedgerError(
                        f"{self.path}:{lineno}: not valid JSON ({error})"
                    ) from error
                yield LedgerRecord.from_dict(payload)

    def find(self, action: str | None = None) -> list[LedgerRecord]:
        return [r for r in self.records() if action is None or r.action == action]

    def contains_hash(self, value: str) -> bool:
        """Whether some record in this stream has that hash.

        Used to resolve a sibling stream's cross-link. It walks rather than
        indexes because a custody stream is short and correctness here is
        worth more than speed.
        """
        return any(record.hash == value for record in self.records())

    # -- writing -----------------------------------------------------------
    def append(self, action: str, data: dict[str, Any] | None = None,
               timestamp: datetime | None = None) -> LedgerRecord:
        """Add one record and return it.

        The write is flushed and fsynced before returning: a record the caller
        has been told about must survive the machine losing power, or the
        ledger would be claiming more than it can back up.
        """
        if not action:
            raise LedgerError("a ledger record needs an action")
        stamp = (timestamp or datetime.now(timezone.utc)).astimezone(timezone.utc)
        payload = {
            "seq": self._seq + 1,
            "timestamp": stamp.isoformat(),
            "actor": self.actor,
            "action": action,
            "data": data or {},
            "prev": self._head,
        }
        record = LedgerRecord(**payload, hash=digest(payload))

        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record.to_dict(), sort_keys=True, ensure_ascii=False,
                          default=str)
        with self.path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())

        if self._first is None:
            self._first = record
        self._seq = record.seq
        self._head = record.hash
        return record

    def open_stream(self, case_id: str, description: str | None = None,
                    parent_stream: str | None = None,
                    parent_head: str | None = None, **extra: Any) -> LedgerRecord:
        """Write the opening record. Refuses a stream that already has one.

        A stream with no parent is the case's root - the record that opens the
        case itself. Every other stream names the stream it branched from and
        that stream's head at the moment of branching.
        """
        if len(self) > 0:
            raise LedgerError(f"{self.path} already contains records")
        if (parent_stream is None) != (parent_head is None):
            raise LedgerError(
                "a branched stream needs both a parent stream and its head"
            )
        record = self.append(ACTION_STREAM_OPENED, {
            "case_id": case_id,
            "stream_id": self._stream_id,
            "parent_stream": parent_stream,
            "parent_head": parent_head,
            "description": description,
            "tool": _tool_identity(),
            **extra,
        })
        return record

    def register_evidence(self, path: Path | str, evidence_id: str | None = None,
                          description: str | None = None,
                          **extra: Any) -> LedgerRecord:
        """Pin a file by content hash, and record how it was acquired.

        The digest is what makes the record worth anything: it lets anyone
        later show the item they hold is bit-for-bit the item registered here.
        """
        source = Path(path)
        if not source.is_file():
            raise LedgerError(f"not a readable file: {source}")
        stat = source.stat()
        return self.append(ACTION_EVIDENCE_REGISTERED, {
            "evidence_id": evidence_id or source.name,
            "path": str(source.resolve()),
            "size": stat.st_size,
            "sha256": file_digest(source),
            "pinned": True,
            "mtime": datetime.fromtimestamp(
                stat.st_mtime, tz=timezone.utc).isoformat(),
            "description": description,
            **extra,
        })

    def register_source(self, evidence_id: str, kind: str,
                        description: str | None = None,
                        **extra: Any) -> LedgerRecord:
        """Record a source that has no fixed bytes to pin.

        A live journal or a capture still running cannot be hashed: what it
        contains changes while you read it. Recording it as explicitly
        unpinned is more honest than refusing to work with it, and far more
        honest than storing a digest that would mean nothing. Everything
        derived from it is still bound by the event digests.
        """
        return self.append(ACTION_EVIDENCE_REGISTERED, {
            "evidence_id": evidence_id,
            "kind": kind,
            "sha256": None,
            "pinned": False,
            "unpinnable_because": "the source has no fixed content to hash",
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "description": description,
            **extra,
        })

    def verify_evidence(self, evidence_id: str,
                        path: Path | str | None = None) -> tuple[bool, str]:
        """Re-hash a registered item and record the result in the ledger.

        Returns ``(matches, message)``. The check is written to the ledger
        whether it passed or failed - a custody record that only logs good
        news is not a custody record.
        """
        registered = None
        for record in self.find(ACTION_EVIDENCE_REGISTERED):
            if record.data.get("evidence_id") == evidence_id:
                registered = record
        if registered is None:
            raise LedgerError(f"no evidence registered under {evidence_id!r}")
        if not registered.data.get("pinned", True):
            raise LedgerError(
                f"{evidence_id} was registered unpinned "
                f"({registered.data.get('kind', 'no fixed content')}) - there "
                "is no digest to check it against"
            )

        target = Path(path) if path else Path(registered.data["path"])
        if not target.is_file():
            self.append(ACTION_EVIDENCE_VERIFIED, {
                "evidence_id": evidence_id, "path": str(target),
                "matches": False, "reason": "file missing",
            })
            return False, f"{target} is missing"

        actual = file_digest(target)
        expected = registered.data.get("sha256")
        matches = actual == expected
        self.append(ACTION_EVIDENCE_VERIFIED, {
            "evidence_id": evidence_id,
            "path": str(target.resolve()),
            "expected_sha256": expected,
            "actual_sha256": actual,
            "matches": matches,
        })
        message = "hash matches registration" if matches else (
            f"hash differs: registered {expected[:16]}, found {actual[:16]}"
        )
        return matches, message

    def record_events(self, events, evidence_id: str,
                      detail: dict[str, Any] | None = None) -> LedgerRecord:
        """Record that a set of events was derived from an evidence item.

        Only the count and the digests go in, not the events themselves: the
        ledger is a custody record, not a data store. The digests are enough
        to prove later that an exported event set is the one that was ingested.
        """
        digests = [event.digest() for event in events]
        return self.append(ACTION_EVENTS_INGESTED, {
            "evidence_id": evidence_id,
            "count": len(digests),
            "event_digests": digests,
            "set_digest": digest(sorted(digests)),
            **(detail or {}),
        })

    def record_finding(self, summary: str, events=(),
                       **extra: Any) -> LedgerRecord:
        """Record a conclusion, bound to the events it rests on."""
        return self.append(ACTION_FINDING, {
            "summary": summary,
            "derived_from": [event.digest() for event in events],
            **extra,
        })

    def note(self, text: str, **extra: Any) -> LedgerRecord:
        """An examiner's remark, in the same tamper-evident chain."""
        return self.append(ACTION_NOTE, {"text": text, **extra})

    # -- integrity ---------------------------------------------------------
    def verify(self) -> Verification:
        """Walk the chain and report the first thing that does not add up."""
        previous = GENESIS_HASH
        expected_seq = 0
        count = 0
        head = GENESIS_HASH

        try:
            for record in self.records():
                if record.seq != expected_seq:
                    return Verification(
                        False, count, head, record.seq,
                        f"out of order: expected sequence {expected_seq}",
                    )
                if record.prev != previous:
                    return Verification(
                        False, count, head, record.seq,
                        "broken link: prev does not match the preceding record",
                    )
                if record.computed_hash() != record.hash:
                    return Verification(
                        False, count, head, record.seq,
                        "content altered: recomputed hash does not match",
                    )
                previous = head = record.hash
                expected_seq += 1
                count += 1
        except LedgerError as error:
            return Verification(False, count, head, expected_seq, str(error))

        return Verification(True, count, head)


def _tool_identity() -> dict[str, str]:
    from .. import __version__

    return {"name": "spurenjaeger", "version": __version__}
