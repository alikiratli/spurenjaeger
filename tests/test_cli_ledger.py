"""The `ledger` subcommand, mostly for its exit codes.

`check` exists to be wired into a script that must refuse to continue when
custody does not hold, so the status it returns is the actual contract.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from spurenjaeger.cli import main
from spurenjaeger.evidence import Ledger


@pytest.fixture
def case(tmp_path):
    return str(tmp_path / "2026-014")


@pytest.fixture
def evidence(tmp_path):
    target = tmp_path / "auth.log"
    target.write_text("Aug 27 21:00:01 host sshd[1]: Failed password for root\n")
    return target


def run(case, *argv, actor: str = "ali@lab01") -> int:
    return main(["ledger", "--case", case, "--actor", actor, *argv])


def stream_file(case: str, stream_id: str) -> Path:
    return Path(case) / f"ledger-{stream_id}.jsonl"


def rewrite(path: Path, mutate) -> None:
    lines = [json.loads(line) for line
             in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    path.write_text(
        "".join(json.dumps(line, sort_keys=True) + "\n" for line in mutate(lines)),
        encoding="utf-8",
    )


# -- the ordinary run ------------------------------------------------------
def test_open_add_check_is_a_clean_run(case, evidence, capsys):
    assert run(case, "open", "2026-014") == 0
    assert run(case, "add", str(evidence), "--id", "E1") == 0
    assert run(case, "check", "--evidence", "E1") == 0
    assert "hash matches" in capsys.readouterr().out


def test_a_second_custodian_joins_before_writing(case, capsys):
    run(case, "open", "2026-014")
    assert run(case, "join", actor="mehmet@lab02") == 0
    assert "anchored to ali@lab01" in capsys.readouterr().out
    assert run(case, "note", "memory dump looks clean", actor="mehmet@lab02") == 0
    assert run(case, "check") == 0


def test_writing_without_joining_is_refused(case, capsys):
    run(case, "open", "2026-014")
    assert run(case, "note", "sneaking in", actor="mehmet@lab02") == 2
    assert "join the case first" in capsys.readouterr().err


# -- exit codes ------------------------------------------------------------
def test_check_fails_when_the_registered_file_changed(case, evidence, capsys):
    run(case, "open", "2026-014")
    run(case, "add", str(evidence), "--id", "E1")
    evidence.write_text("someone edited this\n")
    assert run(case, "check", "--evidence", "E1") == 3
    assert "MISMATCH" in capsys.readouterr().out


def test_check_fails_when_a_stream_was_edited(case, capsys):
    run(case, "open", "2026-014")
    run(case, "note", "suspect logged in at 21:04")
    rewrite(stream_file(case, "ali@lab01"), lambda lines: [
        {**line, "data": {**line["data"], "text": "nothing of interest"}}
        if line["seq"] == 1 else line for line in lines
    ])
    assert run(case, "check") == 3
    assert "FAILED" in capsys.readouterr().out


def test_check_fails_when_a_parents_history_was_rewritten(case, capsys):
    run(case, "open", "2026-014")
    run(case, "note", "suspect logged in at 21:04")
    run(case, "join", actor="mehmet@lab02")

    # The CLI will not do this - `open` refuses a directory that holds a case -
    # so the forgery has to happen at the file level, which is the realistic
    # threat anyway.
    forged = stream_file(case, "ali@lab01")
    forged.unlink()
    replacement = Ledger(forged, actor="ali@lab01", stream_id="ali@lab01")
    replacement.open_stream("2026-014")
    replacement.note("nothing of interest")

    assert run(case, "check") == 3
    assert "does not link up" in capsys.readouterr().out


def test_a_missing_case_does_not_verify(case, capsys):
    assert run(case, "check") == 3
    assert "holds no case" in capsys.readouterr().out


def test_reopening_a_case_is_reported_not_crashed(case, capsys):
    run(case, "open", "2026-014")
    assert run(case, "open", "2026-015") == 2
    assert "already holds a case" in capsys.readouterr().err


def test_registering_a_missing_file_is_reported(case, tmp_path, capsys):
    run(case, "open", "2026-014")
    assert run(case, "add", str(tmp_path / "nope.img")) == 2
    assert "not a readable file" in capsys.readouterr().err


# -- output ----------------------------------------------------------------
def test_json_output_is_machine_readable(case, evidence, capsys):
    run(case, "open", "2026-014")
    run(case, "add", str(evidence), "--id", "E1")
    capsys.readouterr()  # discard the human-readable output of the setup
    run(case, "--json", "check", "--evidence", "E1")
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["case_id"] == "2026-014"
    assert payload["evidence"]["matches"] is True
    assert len(payload["head"]) == 64


def test_show_lists_every_stream_and_the_case_head(case, evidence, capsys):
    run(case, "open", "2026-014")
    run(case, "add", str(evidence), "--id", "E1")
    run(case, "join", actor="mehmet@lab02")
    capsys.readouterr()
    run(case, "show")
    out = capsys.readouterr().out
    assert "stream ali@lab01 (root)" in out
    assert "stream mehmet@lab02 (from ali@lab01)" in out
    assert "case head" in out


def test_show_can_filter_by_action(case, evidence, capsys):
    run(case, "open", "2026-014")
    run(case, "add", str(evidence), "--id", "E1")
    run(case, "note", "first pass")
    capsys.readouterr()
    run(case, "show", "--action", "note")
    out = capsys.readouterr().out
    assert "note" in out
    assert "evidence_registered" not in out


def test_the_case_directory_can_come_from_the_environment(tmp_path, monkeypatch,
                                                          capsys):
    target = tmp_path / "env-case"
    monkeypatch.setenv("SPURENJAEGER_CASE", str(target))
    assert main(["ledger", "--actor", "ali@lab01", "open", "2026-014"]) == 0
    assert (target / "ledger-ali@lab01.jsonl").exists()
