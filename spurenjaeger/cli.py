"""Command line interface.

    spurenjaeger scan            parse existing logs and print what was found
    spurenjaeger watch           follow the log live
    spurenjaeger arp             dump the neighbour table and local subnets
    spurenjaeger ledger          keep and check a case's chain of custody

The CLI is the reference consumer of the core: whatever it can do, the GUI can
do too, because both sit on top of Monitor.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .detect import Alert, BruteForceDetector, DetectorConfig
from .evidence import Case, LedgerError, from_auth_event
from .filters import EventFilter
from .models import AuthEvent, EventType, NetworkScope
from .monitor import Monitor, MonitorError
from .network import local_networks, neighbour_table

#: where a case directory lives when the operator does not say
DEFAULT_CASE = "spurenjaeger-case"
CASE_ENV = "SPURENJAEGER_CASE"

_RESET = "\033[0m"
_COLOURS = {0: "\033[90m", 1: "\033[36m", 2: "\033[31m"}
#: alerts are louder than the events they summarise
_ALERT_COLOURS = {2: "\033[1;33m", 3: "\033[1;31m"}
_SCOPE_LABEL = {
    NetworkScope.LOCAL: "same subnet",
    NetworkScope.REMOTE: "routed",
    NetworkScope.LOOPBACK: "localhost",
    NetworkScope.UNKNOWN: "unknown",
    NetworkScope.NONE: "-",
}


def _use_colour(stream) -> bool:
    return hasattr(stream, "isatty") and stream.isatty()


def format_event(event: AuthEvent, colour: bool = False, verbose: bool = False) -> str:
    stamp = event.timestamp.strftime("%Y-%m-%d %H:%M:%S")
    origin = event.source_ip or event.tty or "local"
    mac = event.mac or "-"
    line = (
        f"{stamp}  {event.event_type.value:<22} "
        f"{(event.username or '?'):<16} {origin:<24} "
        f"{mac:<18} {_SCOPE_LABEL[event.scope]}"
    )
    if verbose:
        details = [f"service={event.service}"]
        if event.method:
            details.append(f"method={event.method}")
        if event.target_user:
            details.append(f"target={event.target_user}")
        if event.command:
            details.append(f"command={event.command}")
        if event.invalid_user:
            details.append("account=nonexistent")
        if event.mac_note:
            details.append(f"note={event.mac_note}")
        line += "\n    " + "  ".join(details)
    if colour:
        line = f"{_COLOURS[event.severity]}{line}{_RESET}"
    return line


def _header() -> str:
    return (
        f"{'TIME':<19}  {'EVENT':<22} {'USER':<16} {'ORIGIN':<24} "
        f"{'MAC':<18} SCOPE"
    )


def _build_monitor(args) -> Monitor:
    return Monitor(
        log_path=Path(args.log) if args.log else None,
        use_journal=args.journal if args.journal else None,
    )


def _filter(events, args):
    return EventFilter(
        failures_only=args.failures_only,
        local_only=args.local_only,
        username=args.user,
        source_ip=args.ip,
    ).apply(events)


def format_alert(alert: Alert, colour: bool = False) -> str:
    stamp = alert.timestamp.strftime("%Y-%m-%d %H:%M:%S")
    line = f"!! {stamp}  {alert.kind.value:<22} {alert.source:<24} {alert.summary()}"
    if colour:
        line = f"{_ALERT_COLOURS[alert.severity]}{line}{_RESET}"
    return line


def _build_detector(args) -> BruteForceDetector | None:
    if args.no_alerts:
        return None
    config = DetectorConfig()
    if args.threshold is not None:
        config.failure_threshold = args.threshold
    if args.window is not None:
        config.window_seconds = args.window
    try:
        return BruteForceDetector(config)
    except ValueError as error:
        raise SystemExit(f"spurenjaeger: {error}")


def _emit(events, args, stream=sys.stdout) -> int:
    colour = not args.no_colour and _use_colour(stream)
    count = 0
    if not args.json:
        print(_header(), file=stream)
    for event in events:
        count += 1
        if args.json:
            record = {"record": "event", **event.to_dict()}
            print(json.dumps(record, default=str), file=stream, flush=True)
        else:
            print(format_event(event, colour=colour, verbose=args.verbose),
                  file=stream, flush=True)
    return count


def _emit_alert(alert: Alert, args, stream=sys.stdout) -> None:
    if args.json:
        record = {"record": "alert", **alert.to_dict()}
        print(json.dumps(record, default=str), file=stream, flush=True)
    else:
        colour = not args.no_colour and _use_colour(stream)
        print(format_alert(alert, colour=colour), file=stream, flush=True)


def _events_behind(alert: Alert, events: list) -> list:
    """The neutral events an alert was drawn from.

    The detector keeps only the timestamps and usernames of the failures in
    its window, not the events themselves, so this is a reconstruction from
    the same run's output: the failures from that source between the alert's
    first_seen and the alert itself, plus the login that triggered a
    success-after-failures. It matches what the detector held, but the ledger
    record says how the set was derived rather than implying the detector
    handed it over.
    """
    return [
        event for event in events
        if event.origin == alert.source
        and alert.first_seen <= event.timestamp <= alert.timestamp
        and (event.kind.endswith(("login_failure", "invalid_user"))
             or event.kind.endswith("login_success"))
    ]


def _record_scan(args, monitor: Monitor, auth_events: list[AuthEvent],
                 alerts: list[Alert]) -> str:
    """Write what this scan collected and concluded into the case.

    Registration first, because that is the acquisition; then what was derived
    from it; then the conclusions, each bound to the events it rests on. The
    order is the order the claims depend on each other in.
    """
    case = Case(Path(args.case), actor=args.actor)
    ledger = case.stream(args.stream)

    kind, path = monitor.resolve_source()
    evidence_id = args.evidence_id or (path.name if path else "systemd-journal")
    if path is not None:
        ledger.register_evidence(path, evidence_id=evidence_id,
                                 description=args.description)
    else:
        ledger.register_source(
            evidence_id, kind="systemd-journal",
            description=args.description,
            host=os.uname().nodename if hasattr(os, "uname") else None,
        )

    # The locator is the event's position in this ingest, not a byte offset -
    # the parser does not carry line numbers. raw_digest pins the exact line
    # content, which is the stronger handle for finding it again anyway.
    events = [
        from_auth_event(event, evidence_id, locator=f"{evidence_id}#{index}")
        for index, event in enumerate(auth_events)
    ]
    ledger.record_events(events, evidence_id, detail={
        "included_rotated": not args.no_rotated,
        "source_kind": kind,
    })

    for alert in alerts:
        ledger.record_finding(
            alert.summary(),
            _events_behind(alert, events),
            kind=alert.kind.value,
            source=alert.source,
            severity=alert.severity,
            binding="reconstructed from source and correlation window",
        )
    return (f"recorded {len(events)} event(s) and {len(alerts)} finding(s) "
            f"as {evidence_id} in stream {ledger.stream_id}, "
            f"case head {case.head()[:16]}")


def cmd_scan(args) -> int:
    monitor = _build_monitor(args)
    detector = _build_detector(args)

    # Detection runs over everything, not over what the display filters keep:
    # narrowing the view must not change what counts as an attack.
    all_events = monitor.scan(include_rotated=not args.no_rotated)
    alerts = detector.feed_all(all_events) if detector else []

    recorded = _record_scan(args, monitor, all_events, alerts) if args.case else None

    events = list(_filter(all_events, args))
    if args.limit:
        events = events[-args.limit:]

    count = _emit(events, args)
    for alert in alerts:
        if args.json:
            _emit_alert(alert, args)

    if not args.json:
        print(f"\n{count} event(s) from {monitor.describe_source()}")
        _print_summary(events)
        _print_alerts(alerts, args)
        if recorded:
            print(f"\n{recorded}")
    elif recorded:
        print(json.dumps({"record": "custody", "summary": recorded}), flush=True)
    return 0


def cmd_watch(args) -> int:
    monitor = _build_monitor(args)
    detector = _build_detector(args)
    event_filter = EventFilter(
        failures_only=args.failures_only,
        local_only=args.local_only,
        username=args.user,
        source_ip=args.ip,
    )
    colour = not args.no_colour and _use_colour(sys.stdout)

    if not args.json:
        print(f"# watching {monitor.describe_source()} - Ctrl+C to stop\n")
        print(_header())
    try:
        for event in monitor.stream(from_start=args.from_start):
            # Feed before filtering, for the same reason as in scan.
            for alert in (detector.feed(event) if detector else []):
                _emit_alert(alert, args)
            if not event_filter.matches(event):
                continue
            if args.json:
                record = {"record": "event", **event.to_dict()}
                print(json.dumps(record, default=str), flush=True)
            else:
                print(format_event(event, colour=colour, verbose=args.verbose),
                      flush=True)
    except KeyboardInterrupt:
        print("\n# stopped", file=sys.stderr)
    return 0


def _print_alerts(alerts: list[Alert], args) -> None:
    if not alerts:
        return
    colour = not args.no_colour and _use_colour(sys.stdout)
    print(f"\n{len(alerts)} alert(s):")
    for alert in alerts:
        print("  " + format_alert(alert, colour=colour))


def cmd_arp(args) -> int:
    networks = local_networks()
    table = neighbour_table()

    if args.json:
        print(json.dumps({
            "local_networks": [
                {"device": net.device, "network": str(net.network),
                 "address": str(net.address)} for net in networks
            ],
            "neighbours": [
                {"ip": entry.ip, "mac": entry.mac, "device": entry.device,
                 "state": entry.state, "source": entry.source}
                for entry in table.values()
            ],
        }, indent=2))
        return 0

    print("Local subnets (a MAC is only obtainable inside these):")
    if not networks:
        print("  none detected - is the 'ip' command available?")
    for net in networks:
        print(f"  {net.device:<10} {net.address}/{net.network.prefixlen}"
              f"  -> {net.network}")

    print(f"\nNeighbour table ({len(table)} entr(y/ies)):")
    print(f"  {'IP':<40} {'MAC':<18} {'DEV':<10} STATE")
    for entry in sorted(table.values(), key=lambda item: item.ip):
        print(f"  {entry.ip:<40} {entry.mac:<18} {entry.device:<10} {entry.state}")
    return 0


# -- ledger ----------------------------------------------------------------
def _case(args) -> Case:
    directory = args.case or os.environ.get(CASE_ENV) or DEFAULT_CASE
    return Case(Path(directory), actor=args.actor)


def _report_record(record, args, note: str) -> None:
    if args.json:
        print(json.dumps(record.to_dict(), indent=2))
    else:
        print(f"{note} (record {record.seq}, head {record.hash[:16]})")


def cmd_ledger_open(args) -> int:
    case = _case(args)
    ledger = case.open(args.case_id, description=args.description,
                       stream_id=args.stream)
    record = next(iter(ledger.records()))
    _report_record(
        record, args,
        f"opened case {args.case_id} in {case.directory} "
        f"as stream {ledger.stream_id}",
    )
    return 0


def cmd_ledger_join(args) -> int:
    """Add a custodian's stream, counter-signing the parent's head."""
    case = _case(args)
    ledger = case.join(stream_id=args.stream, parent_stream=args.parent,
                       description=args.description)
    record = next(iter(ledger.records()))
    _report_record(
        record, args,
        f"joined case {ledger.case_id} as stream {ledger.stream_id}, "
        f"anchored to {ledger.parent_stream} at {(ledger.parent_head or '')[:16]}",
    )
    return 0


def cmd_ledger_add(args) -> int:
    ledger = _case(args).stream(args.stream)
    record = ledger.register_evidence(
        args.path, evidence_id=args.id, description=args.description
    )
    _report_record(
        record, args,
        f"registered {record.data['evidence_id']} "
        f"sha256={record.data['sha256'][:16]}",
    )
    return 0


def cmd_ledger_note(args) -> int:
    ledger = _case(args).stream(args.stream)
    _report_record(ledger.note(args.text), args, "noted")
    return 0


def cmd_ledger_show(args) -> int:
    case = _case(args)
    streams = case.streams()
    if not streams:
        print(f"{case.directory}: no case here")
        return 0
    if args.stream:
        streams = {args.stream: case.stream(args.stream)}

    if args.json:
        print(json.dumps({
            "case_id": case.case_id,
            "head": case.head(),
            "streams": {
                stream_id: [r.to_dict() for r in ledger.find(args.action)]
                for stream_id, ledger in sorted(streams.items())
            },
        }, indent=2))
        return 0

    for stream_id, ledger in sorted(streams.items()):
        role = "root" if ledger.is_root else f"from {ledger.parent_stream}"
        print(f"\n# stream {stream_id} ({role})")
        records = ledger.find(args.action)
        if not records:
            print("  no matching records")
            continue
        print(f"  {'SEQ':<5} {'TIME (UTC)':<19} {'ACTOR':<24} ACTION")
        for record in records:
            # Seconds are enough to read by; the stored value keeps the
            # precision.
            stamp = record.timestamp[:19].replace("T", " ")
            print(f"  {record.seq:<5} {stamp:<19} {record.actor:<24} "
                  f"{record.action}")
        print(f"  head {ledger.head}")
    print(f"\ncase head {case.head()}")
    return 0


def cmd_ledger_check(args) -> int:
    """Verify every stream and the links between them.

    Exit status is the point of this command: 0 only when everything checked
    out, so it can be wired into a script that refuses to go on otherwise.
    """
    case = _case(args)
    result = case.verify()
    evidence: tuple[bool, str] | None = None
    if args.evidence and result.ok:
        evidence = case.stream(args.stream).verify_evidence(args.evidence)

    if args.json:
        payload = result.to_dict()
        if evidence is not None:
            payload["evidence"] = {
                "evidence_id": args.evidence,
                "matches": evidence[0],
                "message": evidence[1],
            }
        print(json.dumps(payload, indent=2))
    else:
        print(f"{case.directory}: {result.summary()}")
        for check in result.streams:
            print(f"  {check.summary()}")
        for problem in result.problems:
            print(f"  ! {problem}")
        if evidence is not None:
            state = "OK" if evidence[0] else "MISMATCH"
            print(f"  {args.evidence}: {state} - {evidence[1]}")

    if not result.ok:
        return 3
    return 0 if evidence is None or evidence[0] else 3


def _add_ledger_commands(subparsers) -> None:
    ledger = subparsers.add_parser(
        "ledger", help="keep and check a tamper-evident chain of custody")
    ledger.add_argument("--case", metavar="DIR",
                        help=f"case directory (default ${CASE_ENV} "
                             f"or ./{DEFAULT_CASE})")
    ledger.add_argument("--stream", metavar="ID",
                        help="stream to write to (default: this operator's)")
    ledger.add_argument("--actor", metavar="WHO",
                        help="override the recorded operator (default user@host)")
    ledger.add_argument("--json", action="store_true", help="machine readable output")
    actions = ledger.add_subparsers(dest="ledger_command", required=True)

    opened = actions.add_parser("open", help="start a case with its root stream")
    opened.add_argument("case_id")
    opened.add_argument("-d", "--description")
    opened.set_defaults(func=cmd_ledger_open)

    join = actions.add_parser(
        "join", help="add a custodian's stream to an existing case")
    join.add_argument("--parent", metavar="ID",
                      help="stream to anchor to (default: the root stream)")
    join.add_argument("-d", "--description")
    join.set_defaults(func=cmd_ledger_join)

    add = actions.add_parser("add", help="register an evidence file by hash")
    add.add_argument("path")
    add.add_argument("--id", help="identifier to file it under (default: filename)")
    add.add_argument("-d", "--description")
    add.set_defaults(func=cmd_ledger_add)

    note = actions.add_parser("note", help="add an examiner's remark")
    note.add_argument("text")
    note.set_defaults(func=cmd_ledger_note)

    show = actions.add_parser("show", help="list the records, stream by stream")
    show.add_argument("--action", help="only records with this action")
    show.set_defaults(func=cmd_ledger_show)

    check = actions.add_parser(
        "check", help="verify the case (exit 3 if it does not hold)")
    check.add_argument("--evidence", metavar="ID",
                       help="also re-hash this registered item")
    check.set_defaults(func=cmd_ledger_check)


def _print_summary(events: list[AuthEvent]) -> None:
    if not events:
        return
    failures = [event for event in events if event.event_type.is_failure]
    by_ip: dict[str, int] = {}
    for event in failures:
        if event.source_ip:
            by_ip[event.source_ip] = by_ip.get(event.source_ip, 0) + 1
    successes = sum(
        1 for event in events if event.event_type is EventType.LOGIN_SUCCESS
    )
    print(f"  successful logins: {successes}")
    print(f"  failed attempts:   {len(failures)}")
    if by_ip:
        print("  top failing sources:")
        for ip, count in sorted(by_ip.items(), key=lambda item: -item[1])[:5]:
            print(f"    {ip:<40} {count}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="spurenjaeger",
        description="Linux authentication log monitor with network attribution.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-l", "--log", help="auth log file to read")
    common.add_argument("-j", "--journal", action="store_true",
                        help="read from the systemd journal instead of a file")
    common.add_argument("--json", action="store_true", help="one JSON object per event")
    common.add_argument("-v", "--verbose", action="store_true", help="show details")
    common.add_argument("--no-colour", action="store_true", help="disable colours")
    common.add_argument("-f", "--failures-only", action="store_true",
                        help="only failed / invalid-user events")
    common.add_argument("-u", "--user", help="filter by username")
    common.add_argument("--ip", help="filter by source IP")
    common.add_argument("--local-only", action="store_true",
                        help="only peers on an attached subnet (MAC obtainable)")
    common.add_argument("--no-alerts", action="store_true",
                        help="do not correlate events into brute force alerts")
    # DetectorConfig uses slots, so the defaults have to be read off an
    # instance; the class attribute is the slot descriptor, not the value.
    defaults = DetectorConfig()
    common.add_argument("--threshold", type=int, metavar="N",
                        help="failures from one source before it is an alert "
                             f"(default {defaults.failure_threshold})")
    common.add_argument("--window", type=float, metavar="SECONDS",
                        help="length of the correlation window "
                             f"(default {defaults.window_seconds:.0f}s)")

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", parents=[common],
                                 help="parse existing log content")
    scan.add_argument("-n", "--limit", type=int, help="show only the last N events")
    scan.add_argument("--no-rotated", action="store_true",
                      help="skip rotated files (auth.log.1, auth.log.2.gz, ...)")
    # Recording into a case is opt-in: a scan run to look at something is not
    # an examination, and filling a custody record with idle looks would make
    # the record worth less, not more.
    scan.add_argument("--case", metavar="DIR",
                      help="also record this scan in a case's chain of custody")
    scan.add_argument("--stream", metavar="ID",
                      help="stream to write to (default: this operator's)")
    scan.add_argument("--actor", metavar="WHO",
                      help="override the recorded operator (default user@host)")
    scan.add_argument("--evidence-id", metavar="ID",
                      help="identifier for the source (default: its file name)")
    scan.add_argument("--description", metavar="TEXT",
                      help="how the source was acquired")
    scan.set_defaults(func=cmd_scan)

    watch = subparsers.add_parser("watch", parents=[common],
                                  help="follow the log live")
    watch.add_argument("--from-start", action="store_true",
                       help="also emit what is already in the file")
    watch.set_defaults(func=cmd_watch)

    arp = subparsers.add_parser("arp", help="show local subnets and neighbour table")
    arp.add_argument("--json", action="store_true")
    arp.set_defaults(func=cmd_arp)

    _add_ledger_commands(subparsers)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (MonitorError, LedgerError) as error:
        print(f"spurenjaeger: {error}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        # Downstream closed early (`| head`, `| grep -m1`). Detach stdout so the
        # interpreter's shutdown flush cannot raise a second time.
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except OSError:
            pass
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
