"""The custody ledger: chaining, tamper evidence, and evidence binding."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from spurenjaeger.evidence import (
    GENESIS_HASH,
    Event,
    Ledger,
    LedgerError,
    Provenance,
)
from spurenjaeger.evidence.ledger import (
    ACTION_EVIDENCE_VERIFIED,
    ACTION_STREAM_OPENED,
    default_actor,
    stream_filename,
)

BASE = datetime(2026, 8, 27, 21, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def ledger(tmp_path) -> Ledger:
    return Ledger(tmp_path / "case.jsonl", actor="examiner@lab")


def sample_event(seed: str = "a") -> Event:
    return Event(
        origin_timestamp=BASE,
        kind="auth.login_failure",
        actor=seed,
        provenance=Provenance(evidence_id="auth.log", locator=f"auth.log:{seed}"),
    )


def rewrite(ledger: Ledger, mutate) -> None:
    """Edit the ledger file behind its back, the way an attacker would."""
    lines = [json.loads(line) for line in
             ledger.path.read_text(encoding="utf-8").splitlines() if line.strip()]
    lines = mutate(lines)
    ledger.path.write_text(
        "".join(json.dumps(line, sort_keys=True) + "\n" for line in lines),
        encoding="utf-8",
    )


# -- chaining --------------------------------------------------------------
def test_empty_ledger_verifies(ledger):
    result = ledger.verify()
    assert result.ok
    assert result.records == 0
    assert result.head == GENESIS_HASH


def test_first_record_points_at_the_genesis_hash(ledger):
    record = ledger.open_stream("2026-014")
    assert record.seq == 0
    assert record.prev == GENESIS_HASH
    assert record.hash == record.computed_hash()


def test_each_record_links_to_the_one_before(ledger):
    ledger.open_stream("2026-014")
    second = ledger.note("started with the SSH logs")
    third = ledger.note("and the journal")
    assert second.prev == ledger.find(ACTION_STREAM_OPENED)[0].hash
    assert third.prev == second.hash
    assert ledger.head == third.hash


def test_head_survives_reopening_the_file(ledger, tmp_path):
    ledger.open_stream("2026-014")
    ledger.note("first pass")
    reopened = Ledger(tmp_path / "case.jsonl", actor="examiner@lab")
    assert reopened.head == ledger.head
    assert len(reopened) == 2
    assert reopened.append("note", {"text": "second pass"}).seq == 2


def test_a_stream_cannot_be_opened_twice(ledger):
    ledger.open_stream("2026-014")
    with pytest.raises(LedgerError):
        ledger.open_stream("2026-015")


def test_a_branch_needs_both_the_parent_and_its_head(ledger):
    with pytest.raises(LedgerError):
        ledger.open_stream("2026-014", parent_stream="ali@lab01")


def test_the_opening_record_carries_the_stream_identity(tmp_path):
    ledger = Ledger(tmp_path / "s.jsonl", actor="mehmet@lab02",
                    stream_id="mehmet@lab02")
    ledger.open_stream("2026-014", parent_stream="ali@lab01",
                       parent_head="a" * 64)
    assert ledger.stream_id == "mehmet@lab02"
    assert ledger.case_id == "2026-014"
    assert ledger.parent_stream == "ali@lab01"
    assert ledger.parent_head == "a" * 64
    assert not ledger.is_root


def test_a_stream_without_a_parent_is_the_root(ledger):
    ledger.open_stream("2026-014")
    assert ledger.is_root
    assert ledger.parent_head is None


def test_the_identity_in_the_file_wins_over_the_argument(tmp_path):
    """A stream copied in from the field keeps who actually wrote it."""
    path = tmp_path / "ledger-field.jsonl"
    Ledger(path, actor="ali@field", stream_id="ali@field").open_stream("2026-014")
    reopened = Ledger(path, actor="mehmet@lab02", stream_id="mehmet@lab02")
    assert reopened.stream_id == "ali@field"


def test_stream_file_names_survive_awkward_ids():
    assert stream_filename("ali@lab01") == "ledger-ali@lab01.jsonl"
    assert "/" not in stream_filename("ali/lab 01")


def test_contains_hash_finds_a_record_by_its_hash(ledger):
    ledger.open_stream("2026-014")
    middle = ledger.note("the anchor point")
    ledger.note("later work")
    assert ledger.contains_hash(middle.hash)
    assert not ledger.contains_hash("f" * 64)


def test_an_action_is_required(ledger):
    with pytest.raises(LedgerError):
        ledger.append("")


def test_the_opening_record_names_the_tool(ledger):
    record = ledger.open_stream("2026-014", description="barracks laptop")
    assert record.data["tool"]["name"] == "spurenjaeger"
    assert record.data["description"] == "barracks laptop"


def test_actor_defaults_to_the_operating_account(tmp_path):
    assert Ledger(tmp_path / "c.jsonl").actor == default_actor()


# -- tamper evidence -------------------------------------------------------
def test_a_clean_chain_verifies(ledger):
    ledger.open_stream("2026-014")
    for index in range(5):
        ledger.note(f"step {index}")
    result = ledger.verify()
    assert result.ok
    assert result.records == 6
    assert result.head == ledger.head
    assert "verified" in result.summary()


def test_editing_a_record_is_detected_at_that_record(ledger):
    ledger.open_stream("2026-014")
    ledger.note("suspect logged in at 21:04")
    ledger.note("closing for the day")

    def alter(lines):
        lines[1]["data"]["text"] = "suspect logged in at 03:04"
        return lines

    rewrite(ledger, alter)
    result = ledger.verify()
    assert not result.ok
    assert result.broken_at == 1
    assert "altered" in result.reason


def test_removing_a_record_breaks_the_chain(ledger):
    ledger.open_stream("2026-014")
    ledger.note("the inconvenient one")
    ledger.note("the next one")
    rewrite(ledger, lambda lines: [lines[0], lines[2]])
    result = ledger.verify()
    assert not result.ok
    assert result.broken_at == 2


def test_re_hashing_an_edited_record_still_breaks_the_link(ledger):
    """The obvious forgery: change the text, then fix up its own hash."""
    ledger.open_stream("2026-014")
    ledger.note("original")
    ledger.note("untouched")

    def alter(lines):
        from spurenjaeger.evidence.canonical import digest

        lines[1]["data"]["text"] = "rewritten"
        payload = {k: v for k, v in lines[1].items() if k != "hash"}
        lines[1]["hash"] = digest(payload)
        return lines

    rewrite(ledger, alter)
    result = ledger.verify()
    assert not result.ok
    assert result.broken_at == 2  # the record after it no longer links up
    assert "broken link" in result.reason


def test_appending_out_of_order_is_detected(ledger):
    ledger.open_stream("2026-014")
    ledger.note("one")

    def alter(lines):
        lines[1]["seq"] = 7
        return lines

    rewrite(ledger, alter)
    result = ledger.verify()
    assert not result.ok
    assert "out of order" in result.reason


def test_a_corrupt_line_fails_verification_instead_of_crashing(ledger):
    ledger.open_stream("2026-014")
    with ledger.path.open("a", encoding="utf-8") as handle:
        handle.write('{"seq": 1, "truncat\n')
    result = ledger.verify()
    assert not result.ok
    assert "not valid JSON" in result.reason


def test_verification_result_serialises(ledger):
    ledger.open_stream("2026-014")
    payload = ledger.verify().to_dict()
    assert payload["ok"] is True
    assert payload["records"] == 1


# -- evidence binding ------------------------------------------------------
def test_registering_an_item_pins_its_hash(ledger, tmp_path):
    target = tmp_path / "auth.log"
    target.write_text("Aug 27 21:00:00 host sshd[1]: Failed password\n")
    record = ledger.register_evidence(target, description="seized laptop")
    assert record.data["evidence_id"] == "auth.log"
    assert len(record.data["sha256"]) == 64
    assert record.data["size"] == target.stat().st_size


def test_registering_something_that_is_not_a_file_is_refused(ledger, tmp_path):
    with pytest.raises(LedgerError):
        ledger.register_evidence(tmp_path / "nope.img")


def test_an_unchanged_item_verifies(ledger, tmp_path):
    target = tmp_path / "auth.log"
    target.write_text("untouched\n")
    ledger.register_evidence(target, evidence_id="E1")
    matches, message = ledger.verify_evidence("E1")
    assert matches
    assert "matches" in message


def test_a_changed_item_is_caught_and_the_failure_is_recorded(ledger, tmp_path):
    target = tmp_path / "auth.log"
    target.write_text("original\n")
    ledger.register_evidence(target, evidence_id="E1")
    target.write_text("someone edited this\n")

    matches, message = ledger.verify_evidence("E1")
    assert not matches
    assert "differs" in message

    check = ledger.find(ACTION_EVIDENCE_VERIFIED)[-1]
    assert check.data["matches"] is False
    assert ledger.verify().ok  # the ledger itself is still sound


def test_a_missing_item_is_recorded_as_a_failure(ledger, tmp_path):
    target = tmp_path / "auth.log"
    target.write_text("here for now\n")
    ledger.register_evidence(target, evidence_id="E1")
    target.unlink()
    matches, _ = ledger.verify_evidence("E1")
    assert not matches
    assert ledger.find(ACTION_EVIDENCE_VERIFIED)[-1].data["reason"] == "file missing"


def test_an_unpinnable_source_is_recorded_as_such(ledger):
    """A live journal has no fixed bytes; saying so beats a meaningless hash."""
    record = ledger.register_source("systemd-journal", kind="systemd-journal",
                                    description="live host")
    assert record.data["pinned"] is False
    assert record.data["sha256"] is None
    assert "no fixed content" in record.data["unpinnable_because"]


def test_an_unpinned_source_cannot_be_hash_checked(ledger):
    ledger.register_source("systemd-journal", kind="systemd-journal")
    with pytest.raises(LedgerError, match="registered unpinned"):
        ledger.verify_evidence("systemd-journal")


def test_verifying_an_unregistered_item_is_an_error(ledger):
    ledger.open_stream("2026-014")
    with pytest.raises(LedgerError):
        ledger.verify_evidence("E9")


def test_a_relocated_copy_can_be_checked_against_its_registration(
        ledger, tmp_path):
    original = tmp_path / "auth.log"
    original.write_text("carried over\n")
    ledger.register_evidence(original, evidence_id="E1")
    copy = tmp_path / "working" / "auth.log"
    copy.parent.mkdir()
    copy.write_bytes(original.read_bytes())
    matches, _ = ledger.verify_evidence("E1", path=copy)
    assert matches


# -- binding findings to events -------------------------------------------
def test_ingested_events_are_recorded_by_digest_not_by_value(ledger):
    events = [sample_event("a"), sample_event("b")]
    record = ledger.record_events(events, evidence_id="auth.log")
    assert record.data["count"] == 2
    assert record.data["event_digests"] == [e.digest() for e in events]
    assert "attributes" not in json.dumps(record.data)


def test_the_set_digest_ignores_ingest_order(ledger, tmp_path):
    events = [sample_event("a"), sample_event("b")]
    first = ledger.record_events(events, evidence_id="auth.log")
    other = Ledger(tmp_path / "other.jsonl", actor="examiner@lab")
    second = other.record_events(list(reversed(events)), evidence_id="auth.log")
    assert first.data["set_digest"] == second.data["set_digest"]


def test_a_finding_points_back_at_the_events_it_rests_on(ledger):
    events = [sample_event("a"), sample_event("b")]
    record = ledger.record_finding("brute force from 203.0.113.19", events)
    assert record.data["derived_from"] == [e.digest() for e in events]
    assert ledger.verify().ok
