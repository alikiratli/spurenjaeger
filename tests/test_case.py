"""Several custody streams bound into one case.

The interesting behaviour is not in any single stream - that is covered in
test_ledger.py - but in what the cross-links between them make impossible.
"""

from __future__ import annotations

import json

import pytest

from spurenjaeger.evidence import GENESIS_HASH, Case, Ledger, LedgerError
from spurenjaeger.evidence.canonical import digest


@pytest.fixture
def case(tmp_path) -> Case:
    return Case(tmp_path / "2026-014", actor="ali@lab01")


def joined(case: Case, who: str, parent: str | None = None) -> Ledger:
    """A second custodian joining the case under their own id."""
    return Case(case.directory, actor=who).join(parent_stream=parent)


def rewrite(ledger: Ledger, mutate) -> None:
    lines = [json.loads(line) for line in
             ledger.path.read_text(encoding="utf-8").splitlines() if line.strip()]
    ledger.path.write_text(
        "".join(json.dumps(line, sort_keys=True) + "\n" for line in mutate(lines)),
        encoding="utf-8",
    )


# -- opening and joining ---------------------------------------------------
def test_opening_creates_a_root_stream_named_after_the_operator(case):
    ledger = case.open("2026-014", description="barracks laptop")
    assert ledger.stream_id == "ali@lab01"
    assert ledger.is_root
    assert case.case_id == "2026-014"
    assert ledger.path.name == "ledger-ali@lab01.jsonl"


def test_a_case_cannot_be_opened_twice(case):
    case.open("2026-014")
    with pytest.raises(LedgerError):
        case.open("2026-015")


def test_joining_anchors_the_new_stream_to_the_parents_head(case):
    root = case.open("2026-014")
    root.note("took the images")
    expected_head = Case(case.directory).streams()["ali@lab01"].head

    second = joined(case, "mehmet@lab02")
    assert second.case_id == "2026-014"
    assert second.parent_stream == "ali@lab01"
    assert second.parent_head == expected_head
    assert not second.is_root


def test_a_stream_can_branch_from_another_non_root_stream(case):
    case.open("2026-014")
    joined(case, "mehmet@lab02")
    third = joined(case, "ayse@lab03", parent="mehmet@lab02")
    assert third.parent_stream == "mehmet@lab02"


def test_joining_a_directory_with_no_case_is_refused(case):
    with pytest.raises(LedgerError):
        joined(case, "mehmet@lab02")


def test_the_same_custodian_cannot_join_twice(case):
    case.open("2026-014")
    joined(case, "mehmet@lab02")
    with pytest.raises(LedgerError):
        joined(case, "mehmet@lab02")


def test_naming_a_parent_that_is_not_in_the_case_is_refused(case):
    case.open("2026-014")
    with pytest.raises(LedgerError):
        joined(case, "mehmet@lab02", parent="nobody@nowhere")


def test_writing_without_joining_first_is_refused_with_a_useful_message(case):
    case.open("2026-014")
    with pytest.raises(LedgerError, match="join the case first"):
        Case(case.directory, actor="mehmet@lab02").stream()


def test_the_operators_own_stream_is_the_default_target(case):
    case.open("2026-014")
    case.stream().note("still me")
    assert len(case.stream()) == 2


# -- the case head ---------------------------------------------------------
def test_an_empty_directory_has_the_genesis_head(case):
    assert case.head() == GENESIS_HASH


def test_the_case_head_covers_every_stream(case):
    case.open("2026-014")
    joined(case, "mehmet@lab02")
    streams = case.streams()
    assert case.head() == digest(sorted(
        [sid, ledger.head] for sid, ledger in streams.items()
    ))


def test_the_case_head_moves_when_any_stream_does(case):
    case.open("2026-014")
    joined(case, "mehmet@lab02")
    before = case.head()
    Case(case.directory, actor="mehmet@lab02").stream().note("found something")
    assert case.head() != before


def test_the_case_head_does_not_depend_on_read_order(case, tmp_path):
    """Two custodians must be able to quote the same value independently."""
    case.open("2026-014")
    joined(case, "mehmet@lab02")
    assert Case(case.directory, actor="mehmet@lab02").head() == case.head()


# -- verification ----------------------------------------------------------
def test_a_clean_case_verifies(case):
    case.open("2026-014")
    joined(case, "mehmet@lab02")
    result = case.verify()
    assert result.ok
    assert result.case_id == "2026-014"
    assert len(result.streams) == 2
    assert result.problems == []
    assert all(check.linked in (None, True) for check in result.streams)


def test_an_empty_directory_does_not_verify(case):
    result = case.verify()
    assert not result.ok
    assert "holds no case" in result.problems[0]


def test_a_broken_stream_fails_the_whole_case(case):
    case.open("2026-014")
    second = joined(case, "mehmet@lab02")
    second.note("a finding someone dislikes")
    rewrite(second, lambda lines: [
        {**line, "data": {**line["data"], "text": "nothing found"}}
        if line["seq"] == 1 else line for line in lines
    ])
    result = case.verify()
    assert not result.ok
    assert any(not check.ok for check in result.streams)


def test_rewriting_a_parents_history_breaks_the_childs_anchor(case):
    """The point of the whole arrangement.

    Ali opens the case and records something. Mehmet joins, pinning Ali's head
    at that moment. Ali then rewrites his own chain from scratch - a perfectly
    valid file on its own. Mehmet's stream, which Ali does not control, no
    longer resolves, and the case says so.
    """
    root = case.open("2026-014")
    root.note("suspect logged in at 21:04")
    joined(case, "mehmet@lab02")

    forged = case.directory / "ledger-ali@lab01.jsonl"
    forged.unlink()
    replacement = Ledger(forged, actor="ali@lab01", stream_id="ali@lab01")
    replacement.open_stream("2026-014")
    replacement.note("nothing of interest")

    assert replacement.verify().ok  # the forged file is internally consistent
    result = case.verify()
    assert not result.ok
    assert any("does not link up" in problem for problem in result.problems)
    assert result.streams[1].linked is False


def test_a_stream_belonging_to_another_case_is_rejected(case, tmp_path):
    case.open("2026-014")
    other = Case(tmp_path / "2026-015", actor="ayse@lab03")
    other.open("2026-015")
    stranger = other.directory / "ledger-ayse@lab03.jsonl"
    (case.directory / stranger.name).write_bytes(stranger.read_bytes())

    result = case.verify()
    assert not result.ok
    assert any("disagree on the case id" in problem for problem in result.problems)


def test_two_roots_are_reported(case):
    case.open("2026-014")
    second = Ledger(case.directory / "ledger-mehmet@lab02.jsonl",
                    actor="mehmet@lab02", stream_id="mehmet@lab02")
    second.open_stream("2026-014")  # opened as a root instead of joining
    result = case.verify()
    assert not result.ok
    assert any("more than one root" in problem for problem in result.problems)


def test_a_stream_with_no_opening_record_is_reported(case):
    case.open("2026-014")
    stray = Ledger(case.directory / "ledger-stray.jsonl", actor="x@y")
    stray.append("note", {"text": "wrote before opening"})
    result = case.verify()
    assert not result.ok
    assert any(check.reason == "no opening record" for check in result.streams)


def test_verification_serialises_with_its_streams(case):
    case.open("2026-014")
    joined(case, "mehmet@lab02")
    payload = case.verify().to_dict()
    assert payload["ok"] is True
    assert len(payload["streams"]) == 2
    assert payload["streams"][1]["linked"] is True
    assert "case head" in payload["summary"]


def test_a_field_stream_keeps_its_identity_when_copied_in(case, tmp_path):
    """Acquisition happens offline; the stream merges by being copied in."""
    case.open("2026-014")
    field_dir = tmp_path / "field"
    field_dir.mkdir()
    # The field laptop joins from a copy of the case directory it carries out.
    carried = Case(case.directory, actor="ali@field-laptop")
    away = carried.join()
    away.register_evidence(
        _file(tmp_path / "sda1.img", b"disk image bytes"), evidence_id="E1")

    moved = field_dir / "renamed-by-someone.jsonl"
    moved.write_bytes(away.path.read_bytes())
    assert Ledger(moved).stream_id == "ali@field-laptop"
    assert case.verify().ok


def _file(path, content: bytes):
    path.write_bytes(content)
    return path
