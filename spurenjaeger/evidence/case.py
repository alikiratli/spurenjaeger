"""A case: several custody streams, bound together and verifiable as one.

A case is the unit that matters outside the tool. It is what a report is
written about and what gets challenged. But it is not the unit that can be
*written*: custody belongs to a person, and one append-only file written by
two examiners at once is a corrupt file.

So a case is a directory, and each custodian writes their own stream inside
it:

    cases/2026-014/
      ledger-ali@lab01.jsonl          root: opened the case, took the images
      ledger-mehmet@lab02.jsonl       joined for the memory analysis
      ledger-ali@field-laptop.jsonl   acquired on site, copied in afterwards

Single-writer is then structural rather than hoped for, and a stream acquired
offline merges into the case by being copied into the directory.

What binds the streams is the opening record of each one. A stream that joins
a case names its parent and **the parent's head hash at the moment it
joined**. That reference is what makes the arrangement worth more than the
sum of its files:

* the parent cannot rewrite its own history before that point, because the
  child's reference would stop resolving - and the child is a file the parent
  does not control
* an offline stream cannot be retrofitted onto a different case afterwards
* a second custodian joining is, in effect, counter-signing the first one's
  chain up to that point

The case head is one value derived from all of them - the digest of the sorted
``(stream_id, head)`` pairs, so it does not depend on the order streams happen
to be read in. That is the single line worth putting in a report, quoting to a
second custodian, or writing down somewhere outside the machine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .canonical import GENESIS_HASH, digest
from .ledger import Ledger, LedgerError, default_actor, stream_filename

#: what a case directory's stream files are named
STREAM_GLOB = "ledger-*.jsonl"


@dataclass(slots=True)
class StreamCheck:
    """Per-stream outcome inside a case verification."""

    stream_id: str
    path: Path
    records: int
    head: str
    ok: bool
    parent_stream: str | None = None
    parent_head: str | None = None
    #: None when there is nothing to link (root), else whether it resolved
    linked: bool | None = None
    reason: str | None = None

    def summary(self) -> str:
        role = "root" if self.parent_stream is None else f"from {self.parent_stream}"
        if not self.ok:
            return f"{self.stream_id} ({role}): FAILED - {self.reason}"
        link = "" if self.linked is None else (
            ", link verified" if self.linked else ", LINK BROKEN"
        )
        return (f"{self.stream_id} ({role}): {self.records} record(s), "
                f"head {self.head[:16]}{link}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "stream_id": self.stream_id,
            "path": str(self.path),
            "records": self.records,
            "head": self.head,
            "ok": self.ok,
            "parent_stream": self.parent_stream,
            "parent_head": self.parent_head,
            "linked": self.linked,
            "reason": self.reason,
            "summary": self.summary(),
        }


@dataclass(slots=True)
class CaseVerification:
    ok: bool
    case_id: str | None
    head: str
    streams: list[StreamCheck] = field(default_factory=list)
    #: case-level problems: no root, two roots, mismatched case ids, ...
    problems: list[str] = field(default_factory=list)

    def summary(self) -> str:
        if self.ok:
            return (f"case {self.case_id}: {len(self.streams)} stream(s) "
                    f"verified, case head {self.head[:16]}")
        first = self.problems[0] if self.problems else "a stream did not verify"
        return f"case {self.case_id or '?'}: FAILED - {first}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "case_id": self.case_id,
            "head": self.head,
            "streams": [check.to_dict() for check in self.streams],
            "problems": self.problems,
            "summary": self.summary(),
        }


class Case:
    """A directory of custody streams, opened, joined and verified as one."""

    def __init__(self, directory: Path | str, actor: str | None = None) -> None:
        self.directory = Path(directory)
        self.actor = actor or default_actor()

    # -- streams -----------------------------------------------------------
    def stream_paths(self) -> list[Path]:
        if not self.directory.is_dir():
            return []
        return sorted(self.directory.glob(STREAM_GLOB))

    def streams(self) -> dict[str, Ledger]:
        """Every stream in the case, keyed by the id recorded inside it.

        The id comes from the opening record, never from the file name: a
        stream copied in from a field laptop keeps its identity regardless of
        what the file ended up being called.
        """
        found: dict[str, Ledger] = {}
        for path in self.stream_paths():
            ledger = Ledger(path, actor=self.actor)
            found[ledger.stream_id] = ledger
        return found

    def root(self) -> Ledger | None:
        """The stream that opened the case - the one with no parent."""
        for ledger in self.streams().values():
            if ledger.is_root:
                return ledger
        return None

    @property
    def case_id(self) -> str | None:
        root = self.root()
        return root.case_id if root else None

    def path_for(self, stream_id: str) -> Path:
        return self.directory / stream_filename(stream_id)

    def stream(self, stream_id: str | None = None) -> Ledger:
        """An existing stream, by id; defaults to the current actor's.

        Refuses to conjure a stream that is not there. Joining a case is a
        deliberate act that anchors you to a parent head, so it must not
        happen as a side effect of writing a note.
        """
        wanted = stream_id or self.actor
        streams = self.streams()
        if wanted in streams:
            return streams[wanted]
        if not streams:
            raise LedgerError(
                f"{self.directory} holds no case - open one first"
            )
        raise LedgerError(
            f"no stream {wanted!r} in {self.directory} - join the case first "
            f"(existing: {', '.join(sorted(streams))})"
        )

    # -- opening and joining -----------------------------------------------
    def open(self, case_id: str, description: str | None = None,
             stream_id: str | None = None) -> Ledger:
        """Start the case with its root stream."""
        if self.streams():
            raise LedgerError(f"{self.directory} already holds a case")
        stream_id = stream_id or self.actor
        ledger = Ledger(self.path_for(stream_id), actor=self.actor,
                        stream_id=stream_id)
        ledger.open_stream(case_id, description=description)
        return ledger

    def join(self, stream_id: str | None = None,
             parent_stream: str | None = None,
             description: str | None = None) -> Ledger:
        """Add a custodian's stream, anchored to a parent's current head.

        The parent defaults to the root stream, which is the ordinary case:
        whoever opened the case is who you are counter-signing. Naming a
        different parent is for a chain that genuinely branched off someone
        else's work.
        """
        streams = self.streams()
        if not streams:
            raise LedgerError(f"{self.directory} holds no case - open one first")

        stream_id = stream_id or self.actor
        if stream_id in streams:
            raise LedgerError(f"stream {stream_id!r} already exists in this case")

        if parent_stream is None:
            parent = self.root()
            if parent is None:
                raise LedgerError(
                    f"{self.directory} has no root stream to join"
                )
        elif parent_stream in streams:
            parent = streams[parent_stream]
        else:
            raise LedgerError(f"no stream {parent_stream!r} in {self.directory}")

        if parent.case_id is None:
            raise LedgerError(f"stream {parent.stream_id!r} has no opening record")

        ledger = Ledger(self.path_for(stream_id), actor=self.actor,
                        stream_id=stream_id)
        ledger.open_stream(
            parent.case_id,
            description=description,
            parent_stream=parent.stream_id,
            parent_head=parent.head,
        )
        return ledger

    # -- integrity ---------------------------------------------------------
    def head(self) -> str:
        """One value covering every stream, independent of read order."""
        streams = self.streams()
        if not streams:
            return GENESIS_HASH
        return digest(sorted([sid, ledger.head] for sid, ledger in streams.items()))

    def verify(self) -> CaseVerification:
        """Verify every stream, then the links that make them one case.

        A broken cross-link is reported rather than raised: it is a finding
        about the evidence, and the examiner needs to see the rest of the
        picture alongside it.
        """
        problems: list[str] = []
        checks: list[StreamCheck] = []
        streams = self.streams()

        if not streams:
            return CaseVerification(
                False, None, GENESIS_HASH,
                problems=[f"{self.directory} holds no case"],
            )

        for stream_id in sorted(streams):
            ledger = streams[stream_id]
            result = ledger.verify()
            check = StreamCheck(
                stream_id=stream_id,
                path=ledger.path,
                records=result.records,
                head=result.head,
                ok=result.ok,
                parent_stream=ledger.parent_stream,
                parent_head=ledger.parent_head,
                reason=result.reason,
            )
            if result.ok and ledger.case_id is None:
                check.ok = False
                check.reason = "no opening record"
            checks.append(check)

        # Case-level shape: exactly one root, one case id, resolvable links.
        roots = [c for c in checks if c.ok and c.parent_stream is None]
        if not roots:
            problems.append("no root stream: nothing opened this case")
        elif len(roots) > 1:
            names = ", ".join(sorted(c.stream_id for c in roots))
            problems.append(f"more than one root stream ({names})")

        case_ids = {streams[c.stream_id].case_id for c in checks if c.ok}
        case_ids.discard(None)
        if len(case_ids) > 1:
            problems.append(
                f"streams disagree on the case id ({', '.join(sorted(case_ids))})"
            )

        for check in checks:
            if not check.ok or check.parent_stream is None:
                continue
            parent = streams.get(check.parent_stream)
            if parent is None:
                check.linked = False
                problems.append(
                    f"{check.stream_id} names a parent that is not in the case "
                    f"({check.parent_stream})"
                )
                continue
            check.linked = parent.contains_hash(check.parent_head or "")
            if not check.linked:
                problems.append(
                    f"{check.stream_id} does not link up: its parent "
                    f"{check.parent_stream} has no record with that head - "
                    "the parent's history was rewritten, or this stream "
                    "belongs to another case"
                )

        case_id = next(iter(case_ids), None) if case_ids else None
        ok = not problems and all(check.ok for check in checks)
        return CaseVerification(ok, case_id, self.head(), checks, problems)
