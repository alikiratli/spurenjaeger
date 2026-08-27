# Roadmap: from auth log monitor to forensic correlation

## Why widen the scope at all

Spurenjäger 0.2 does one thing: it reads Linux authentication logs, attributes
attempts to a source (and a MAC when the peer is on the same layer-2 network),
and correlates them into brute force alerts. That is useful, but it is one
source out of many, and the problems that actually cost examiners time sit
between sources rather than inside any one of them.

The four that this project is going after, in the order they hurt:

1. **Tool fragmentation.** A case runs through Autopsy for the disk, Volatility
   for memory, Plaso for the timeline — then the findings are stitched together
   by hand, in a document, with no machine-checkable link back to the data.
2. **Chain of custody.** Who touched what, when, and can you show the item you
   are holding is the item that was seized. Commercial suites do this inside a
   black box; open tools mostly leave it to a spreadsheet.
3. **Clock skew.** Every seized machine states times its own clock believed.
   Aligning several sources into one timeline is manual and, once done, usually
   destroys the original stated times.
4. **Volume.** Terabyte disks make unassisted review impossible; triage has to
   cut the data down before a human sees it, and has to be able to justify
   every cut it made.

## Shape

One package, several stages, connected by a single event shape and one custody
record. Not a monolith — each stage is a separate module with its own CLI verb,
testable on its own — but not three unrelated programs either, because that
would recreate problem 1.

```
 evidence items          pipeline stages                  outputs
 ─────────────           ───────────────                  ───────
 auth.log       ─┐
 journal        ─┤
 disk image     ─┼──►  ingest  ──►  triage  ──►  correlate  ──►  report
 memory dump    ─┤    (Event)     (volume)      (rules over        │
 other logs     ─┘                              one timeline)      │
                              │        │            │              │
                              └────────┴────────────┴──────────────┘
                                             │
                                        custody ledger
                              (hash-chained, append-only, checkable)
```

* **ingest** turns a source into `Event` objects. Each one names the evidence
  item and the exact position inside it that produced it.
* **triage** reduces volume — and records what it dropped and why, so a cut is
  an auditable decision rather than data silently disappearing.
* **correlate** runs rules over the merged timeline. The existing sliding-window
  detector is the first of these; it becomes source-agnostic rather than being
  replaced.
* **ledger** is written to by every stage. It is the spine, not an add-on.

## Design decisions already made

**One event shape, everything else in `attributes`.** `Event` fixes six things:
when, what kind, who, on what, from where, and how we know. Anything a source
knows beyond that goes into a free-form dict. The goal is not to model every
tool's output faithfully — it is to give correlation one set of fields it can
count on.

**Stated time and correction are kept apart.** `origin_timestamp` is what the
source claimed; `clock_offset` is the measured correction; `timestamp` is the
sum and is what timelines are built on. Correction produces a copy, never a
mutation, so a report can show both and a mis-measured skew can be redone
without re-ingesting. `time_basis` records how much the stated time is worth at
all — a filesystem mtime is not a log line is not our own observation.

**Provenance is mandatory, not optional.** An `Event` cannot be constructed
without saying which evidence item and which collector produced it. An event
that cannot be traced back to a byte offset is an assertion, not a finding.

**Recording is opt-in, and unpinnable sources say so.** A scan run to look at
something is not an examination; a custody record filled with idle looks is
worth less, not more. And a live journal has no fixed bytes to hash, so it is
registered as explicitly unpinned rather than given a meaningless digest.

**The ledger stores digests, not data.** Ingest records the count and the hash
of every event derived from an item, plus a set digest that ignores order. That
is enough to prove later that an exported event set is the one that was
ingested, without turning a custody record into a second copy of the evidence.

**Tamper evidence is claimed; tamper proofing is not.** Stated plainly in the
module docstring and the README, because overclaiming here is exactly what
makes a tool indefensible under cross-examination.

**A case is a directory; a stream is a file; a stream has one writer.** The
case is the unit that matters legally, but it is not the unit that can be
written: custody belongs to a person, and one append-only file appended to by
two examiners at once is a corrupt file. Splitting by *writer* — not by host,
which is not a custody unit and does not solve the concurrency problem anyway —
makes single-writer structural instead of hoped for.

**Joining a case anchors you to a parent head.** A stream's opening record
names its parent and the parent's head hash at that moment. Three things fall
out of that one field: the parent cannot rewrite its history before that point
without the child failing to resolve; an offline stream cannot be retrofitted
onto a different case; and a second custodian joining is in effect
counter-signing the first one's chain. That last one is the answer to "where do
you publish the head" — a sibling stream is a record the first custodian does
not control.

**The case head is order-independent.** `digest(sorted((stream_id, head)))`,
the same trick as the ingest set digest, so two custodians compute the same
value without coordinating. That is the one line worth putting in a report.

## Order of work

- [x] **Canonical hashing** — one serialisation whose hash is authoritative.
- [x] **`Event`** — source-agnostic schema with provenance and skew fields.
- [x] **Custody ledger** — hash-chained JSONL, evidence binding, verification.
- [x] **Adapters** — `AuthEvent` and `Alert` into the neutral schema.
- [x] **Cases** — several streams per case, cross-linked at join time, verified
      as one; `spurenjaeger ledger open/join/add/note/show/check`.
- [x] **Wire ingest into the case** — `scan --case` registers the source,
      records every derived event by digest, and writes each alert as a finding
      bound to the events it rests on. Opt-in, and display filters never narrow
      what is recorded.
- [ ] **Timeline store** — merge `Event` streams from several evidence items,
      ordered by corrected time, exportable as JSONL.
- [ ] **Clock skew** — measure an offset against a reference (a known-good NTP
      source, an overlapping event seen in two places), record the measurement
      in the ledger, apply it as `clock_offset`.
- [ ] **Generalise the detector** — the sliding window over `Event.origin`
      instead of `AuthEvent`, so the same rule works on any source.
- [ ] **Second ingest source** — the one that proves the schema was worth it.
      A filesystem walk with hashes and MAC times is the cheapest candidate and
      needs no third-party dependency.
- [ ] **Triage** — hash-list filtering (NSRL-style), time-window and type cuts,
      each recorded in the ledger with its justification.
- [ ] **Report** — findings bound to the events they rest on, and the ledger
      head printed so the report can be checked against the case file.

## Constraints that do not move

* Standard library only in the core. It must run on a fresh Kali install with
  nothing but Python. The GTK front end stays the one exception.
* Python 3.10 floor.
* Every stage's decisions are auditable. A cut with no recorded reason is a bug.
* Nothing overclaims. What the tool cannot prove, it says it cannot prove.
