"""`scan --case`: a normal run leaving a custody record behind.

This is where the evidence layer stops being library code. The properties that
matter are that recording is opt-in, that what gets recorded is bound to the
data it came from, and that a scan cannot quietly write into a case the
operator has not joined.
"""

from __future__ import annotations

import json

import pytest

from spurenjaeger.cli import main
from spurenjaeger.evidence import Case, file_digest
from spurenjaeger.evidence.ledger import (
    ACTION_EVENTS_INGESTED,
    ACTION_EVIDENCE_REGISTERED,
    ACTION_FINDING,
)

#: eight failures three seconds apart, then the login that got in
BRUTE_FORCE = "\n".join(
    [f"Aug 27 21:00:{second:02d} kali sshd[90{second:02d}]: Failed password "
     f"for invalid user admin{second} from 203.0.113.19 port 400{second:02d} ssh2"
     for second in range(0, 24, 3)]
    + ["Aug 27 21:00:30 kali sshd[9030]: Accepted password for root from "
       + "203.0.113.19 port 40030 ssh2"]
) + "\n"


@pytest.fixture
def log(tmp_path):
    target = tmp_path / "auth.log"
    target.write_text(BRUTE_FORCE)
    return target


@pytest.fixture
def case(tmp_path):
    directory = tmp_path / "2026-021"
    main(["ledger", "--case", str(directory), "--actor", "ali@lab01",
          "open", "2026-021"])
    return Case(directory, actor="ali@lab01")


def scan(log, *argv, actor: str = "ali@lab01") -> int:
    return main(["scan", "-l", str(log), "--no-rotated", "--actor", actor, *argv])


def records(case: Case, action: str, stream: str = "ali@lab01") -> list:
    return case.streams()[stream].find(action)


# -- opt in ----------------------------------------------------------------
def test_a_plain_scan_records_nothing(log, tmp_path, capsys):
    assert scan(log) == 0
    assert not (tmp_path / "spurenjaeger-case").exists()
    assert "recorded" not in capsys.readouterr().out


def test_scanning_into_a_case_reports_what_it_wrote(log, case, capsys):
    assert scan(log, "--case", str(case.directory)) == 0
    out = capsys.readouterr().out
    assert "recorded 9 event(s) and 3 finding(s)" in out
    assert "case head" in out


def test_a_scan_cannot_write_into_a_case_it_has_not_joined(log, case, capsys):
    assert scan(log, "--case", str(case.directory), actor="mehmet@lab02") == 2
    assert "join the case first" in capsys.readouterr().err


# -- what gets recorded ----------------------------------------------------
def test_the_source_is_registered_by_hash_before_anything_is_derived(log, case):
    scan(log, "--case", str(case.directory), "--evidence-id", "E1",
         "--description", "imaged on site")
    registered = records(case, ACTION_EVIDENCE_REGISTERED)[0]
    assert registered.seq == 1  # right after the stream opened
    assert registered.data["evidence_id"] == "E1"
    assert registered.data["sha256"] == file_digest(log)
    assert registered.data["pinned"] is True
    assert registered.data["description"] == "imaged on site"


def test_the_evidence_id_defaults_to_the_file_name(log, case):
    scan(log, "--case", str(case.directory))
    assert records(case, ACTION_EVIDENCE_REGISTERED)[0].data["evidence_id"] \
        == "auth.log"


def test_every_parsed_event_is_recorded_by_digest(log, case):
    scan(log, "--case", str(case.directory), "--evidence-id", "E1")
    ingested = records(case, ACTION_EVENTS_INGESTED)[0].data
    assert ingested["count"] == 9
    assert len(set(ingested["event_digests"])) == 9
    assert ingested["evidence_id"] == "E1"
    assert ingested["source_kind"] == "file"


def test_display_filters_do_not_change_what_is_recorded(log, case):
    """Narrowing the view must not narrow the custody record."""
    scan(log, "--case", str(case.directory), "--user", "root", "-n", "1")
    assert records(case, ACTION_EVENTS_INGESTED)[0].data["count"] == 9


def test_findings_are_bound_to_events_from_the_same_ingest(log, case):
    scan(log, "--case", str(case.directory), "--evidence-id", "E1")
    ingested = set(records(case, ACTION_EVENTS_INGESTED)[0].data["event_digests"])
    findings = records(case, ACTION_FINDING)
    assert {f.data["kind"] for f in findings} == {
        "user_enumeration", "brute_force", "success_after_failures"}
    for finding in findings:
        assert finding.data["derived_from"]
        assert set(finding.data["derived_from"]) <= ingested


def test_the_break_in_finding_rests_on_the_failures_and_the_login(log, case):
    scan(log, "--case", str(case.directory))
    finding = next(f for f in records(case, ACTION_FINDING)
                   if f.data["kind"] == "success_after_failures")
    assert len(finding.data["derived_from"]) == 9  # eight failures, one success
    assert finding.data["severity"] == 3
    # The detector does not hand its inputs over, so the record says how the
    # set was arrived at rather than implying it did.
    assert "reconstructed" in finding.data["binding"]


def test_suppressing_alerts_records_events_but_no_findings(log, case):
    scan(log, "--case", str(case.directory), "--no-alerts")
    assert records(case, ACTION_EVENTS_INGESTED)[0].data["count"] == 9
    assert records(case, ACTION_FINDING) == []


# -- the case afterwards ---------------------------------------------------
def test_the_case_still_verifies_after_a_scan(log, case):
    scan(log, "--case", str(case.directory), "--evidence-id", "E1")
    assert case.verify().ok


def test_the_registered_log_can_be_re_checked_later(log, case, capsys):
    scan(log, "--case", str(case.directory), "--evidence-id", "E1")
    assert main(["ledger", "--case", str(case.directory), "--actor", "ali@lab01",
                 "check", "--evidence", "E1"]) == 0
    log.write_text("someone edited the seized log\n")
    assert main(["ledger", "--case", str(case.directory), "--actor", "ali@lab01",
                 "check", "--evidence", "E1"]) == 3


def test_two_scans_of_the_same_log_agree_on_the_event_set(log, case):
    scan(log, "--case", str(case.directory), "--evidence-id", "E1")
    scan(log, "--case", str(case.directory), "--evidence-id", "E1")
    first, second = records(case, ACTION_EVENTS_INGESTED)[:2]
    assert first.data["set_digest"] == second.data["set_digest"]


def test_json_output_still_reports_the_custody_write(log, case, capsys):
    scan(log, "--case", str(case.directory), "--json")
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    custody = [line for line in lines if line.get("record") == "custody"]
    assert len(custody) == 1
    assert "recorded 9 event(s)" in custody[0]["summary"]
