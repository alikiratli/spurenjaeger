# Progress log

Where each working session stopped, and what the next one should pick up.
The plan itself lives in [roadmap.md](roadmap.md); this file is the diary.

---

## 2026-08-27 (3) — the payoff: scan writes its own custody record

Committed both earlier sessions first, on branch `evidence-layer`:
`b195818` (event schema) and `5d08f1a` (chain of custody).

### Done

**`scan --case DIR`** — an ordinary run now leaves a custody record. In order,
because that is the order the claims depend on each other in: register the
source, record every parsed event by digest, then write each alert as a finding
bound to the events it rests on.

New flags on `scan`: `--case`, `--stream`, `--actor`, `--evidence-id`,
`--description`.

**Recording is opt-in.** A scan run to look at something is not an examination,
and a custody record full of idle looks is worth less, not more.

**Display filters never narrow what is recorded** — the same rule that already
governs what gets correlated. There is a test for it, because it is exactly the
kind of thing that would rot silently.

**Unpinnable sources.** `Ledger.register_source()` records a source with no
fixed bytes — the live journal — as explicitly unpinned, with the reason,
rather than storing a digest that would mean nothing. `register_evidence()` now
marks its records `pinned: True`, and `verify_evidence()` refuses an unpinned
registration with a message saying why instead of comparing against `None`.

**Alert binding is honest about being a reconstruction.** The detector keeps
only timestamps and usernames in its window, not the events, so the finding's
`derived_from` is rebuilt from the same run's output by source and window. The
record carries `binding: "reconstructed from source and correlation window"` so
it does not imply the detector handed the set over.

**Tests** — 16 new (`tests/test_cli_scan.py` plus two in `test_ledger.py`),
182 passing. Verified end to end: nine events, three findings, the
success-after-failures finding resting on all eight failures and the login.

### Known softness

* The alert binding above. The clean fix is for `_SourceState` to retain the
  events instead of `(timestamp, username)` tuples, so `Alert` can carry its own
  inputs. That is a change to `detect.py` with test impact — worth doing before
  the report stage, not urgent now.
* Still no `close_case` / sealing verb, and still no re-anchoring (see below).

### Open questions, unchanged

* **Re-anchoring.** `join` anchors to the parent's head at join time only, so
  history after the join is not mutually covered. A periodic `anchor` record
  naming every sibling's current head would close it.
* **Does `Event` need a duration?** Sessions and processes have a start and an
  end; two events is honest but makes some correlation awkward.

### Next session starts here

1. **Timeline store** — merge `Event` streams from several evidence items,
   ordered by corrected time, exportable as JSONL. Nothing else can land until
   a second source has somewhere to go.
2. Then a second ingest source (filesystem walk with hashes and MAC times) —
   the thing that actually proves the neutral schema was worth building.

---

## 2026-08-27 (2) — cases: many streams, one verifiable whole

Answering the question the first session left open: **per case or per host?**

### The decision

**Per case — but the second axis is the *writer*, not the host.**

Host is the wrong axis. The real constraint is "who appends to this file":
the chain is single-writer with an in-memory head, so two concurrent appends
corrupt it. Splitting by host does not fix that — two examiners can work the
same disk image — and a host is not a custody unit anyway. Custody belongs to
a person. Case-level records ("case opened") also have nowhere to live in a
host-keyed file.

So: **a case is a directory, a stream is a file, a stream has one writer.**

```
cases/2026-014/
  ledger-ali@lab01.jsonl          root: opened the case, took the images
  ledger-mehmet@lab02.jsonl       joined for the memory analysis
  ledger-ali@field-laptop.jsonl   acquired on site, copied in afterwards
```

What binds them is one field in each stream's opening record: the parent
stream and **the parent's head hash at the moment of joining**. That single
reference buys three things at once — the parent cannot rewrite its own
history before that point without the child failing to resolve; an offline
stream cannot be retrofitted onto another case; and a second custodian joining
is in effect counter-signing the first one's chain.

That last one closes the gap flagged yesterday. "Publish the head somewhere you
do not control" turns out to have a local answer: a sibling stream is a file
the first custodian does not control.

### Done

**`spurenjaeger/evidence/ledger.py`** — `Ledger` is now explicitly *one
stream*. `open_case` → `open_stream(case_id, parent_stream=, parent_head=)`;
`ACTION_CASE_OPENED` → `ACTION_STREAM_OPENED`. New properties read off the
opening record: `stream_id`, `case_id`, `parent_stream`, `parent_head`,
`is_root`. The id **inside the file** wins over the constructor argument, so a
stream copied in from a field laptop keeps whoever actually wrote it. Added
`contains_hash()` for resolving a sibling's cross-link, and
`stream_filename()` for deriving a safe file name from an id.

**`spurenjaeger/evidence/case.py`** (new) — `Case` over a directory.
`open()` creates the root stream, `join()` anchors a new one to a parent's
current head, `stream()` returns the operator's own and **refuses to conjure
one** (joining is a deliberate act; it must not happen as a side effect of
writing a note). `head()` is `digest(sorted((stream_id, head)))` — order
independent, so two custodians compute the same value without coordinating.
`verify()` checks every chain, then the case-level shape: exactly one root,
one case id, every cross-link resolving. Problems are reported, not raised —
a broken link is a finding about the evidence, and the examiner needs the rest
of the picture next to it.

**CLI** — `--ledger PATH` → `--case DIR` (env `SPURENJAEGER_CASE`, default
`./spurenjaeger-case`), plus `--stream ID`. New `join` verb. `show` now walks
stream by stream and prints the case head; `check` prints per-stream lines and
every case-level problem, exit 3 on any failure.

**Tests** — 32 new, 166 passing (22 GUI skips). The one that matters:
`test_rewriting_a_parents_history_breaks_the_childs_anchor` — Ali rewrites his
whole chain into a file that **verifies perfectly on its own**, and the case
still catches it through Mehmet's stream. Verified end to end on the CLI too.

**Docs** — README custody section rewritten around cases and joining, with the
failure output shown; roadmap records the decision and its reasoning.

### Deliberately not done

* No commit at the time — both sessions were committed at the start of
  session 3 above.
* No `close_case` / sealing verb. Worth having before the report stage.
* `join` always anchors to the parent's head *now*. There is no re-anchor verb,
  so a long-running case has one anchor point per stream rather than periodic
  ones. Periodic mutual anchoring would tighten the guarantee considerably —
  worth thinking about, not obviously worth the complexity yet.

### Open questions for next time

* **Does `Event` need a duration?** Still open from yesterday. A session or a
  process has a start and an end; two events is honest but makes some
  correlation awkward.
* **Re-anchoring.** See above: one anchor per stream at join time only covers
  history before the join. A periodic `anchor` record naming every sibling's
  current head would cover the rest.

### Next session starts here

1. `scan --case DIR --evidence-id ID`: register the log file in the operator's
   stream, convert parsed events through `from_auth_event`, record the set with
   `record_events()`, and record each alert with `record_finding()` bound to the
   events it rests on. This is what makes the custody machinery pay off in a
   normal run rather than only in a demo.
2. Then the timeline store, so a second source has somewhere to go.

---

## 2026-08-27 (1) — the foundation: neutral events and a custody ledger

Starting point: 0.2.0 released, 100 tests, auth log only.

### Done

**`spurenjaeger/evidence/canonical.py`** — the single serialisation whose hash
is authoritative (sorted keys, no whitespace, literal UTF-8), `digest()` for
values and `file_digest()` for evidence files, read in 1 MiB chunks so a disk
image is never loaded into memory.

**`spurenjaeger/evidence/event.py`** — the source-agnostic `Event`. Six fixed
fields plus free-form `attributes`; mandatory `Provenance` (evidence id,
locator, collector, digest of the raw bytes). Stated time and correction are
separate: `origin_timestamp` + `clock_offset` → `timestamp`, with `with_offset()`
returning a copy so the uncorrected value survives. `time_basis` records how
much the stated time is worth (`stated` / `filesystem` / `observed` /
`inferred`). `digest()` is the handle the ledger refers to events by.

**`spurenjaeger/evidence/ledger.py`** — append-only, hash-chained JSONL custody
record. Every entry carries the previous entry's hash; `verify()` walks the
chain and names the first record that does not add up (altered content, broken
link, out-of-order sequence, corrupt line). `register_evidence()` pins a file by
SHA-256 at acquisition; `verify_evidence()` re-hashes it later and writes the
result to the ledger **whether it passed or failed**. `record_events()` stores
digests and a set digest, never the events themselves. Writes are fsynced.

**`spurenjaeger/evidence/adapters.py`** — `AuthEvent` and `Alert` into the
neutral schema. Nothing in the existing pipeline changed; the adapter sits at
the boundary. Origin falls back from source IP to tty, matching how `detect.py`
already decides what counts as the same origin — two places disagreeing there
would silently split one attacker in two.

**`spurenjaeger ledger` CLI** — `open`, `add`, `note`, `show`, `check`.

**Tests** — 34 new, suite at 134 passing. Including the obvious forgery: edit a
record *and* recompute its own hash, and verification still fails at the record
after it.

### Open questions raised here

* Ledger per case or per host? → **answered in session 2 above.**
* Where does the head hash get published? → **largely answered in session 2**:
  a sibling stream's anchor is a record you do not control. An external anchor
  (timestamping authority, co-signed case record) is still the stronger form.
* Does `Event` need a duration? → still open.
