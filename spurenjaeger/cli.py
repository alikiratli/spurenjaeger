"""Command line interface.

    spurenjaeger scan            parse existing logs and print what was found
    spurenjaeger watch           follow the log live
    spurenjaeger arp             dump the neighbour table and local subnets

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
from .models import AuthEvent, EventType, NetworkScope
from .monitor import Monitor, MonitorError
from .network import local_networks, neighbour_table

_RESET = "\033[0m"
_COLOURS = {0: "\033[90m", 1: "\033[36m", 2: "\033[31m"}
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
    for event in events:
        if args.failures_only and not event.event_type.is_failure:
            continue
        if args.user and event.username != args.user:
            continue
        if args.ip and event.source_ip != args.ip:
            continue
        if args.local_only and event.scope is not NetworkScope.LOCAL:
            continue
        yield event


def _emit(events, args, stream=sys.stdout) -> int:
    colour = not args.no_colour and _use_colour(stream)
    count = 0
    if not args.json:
        print(_header(), file=stream)
    for event in events:
        count += 1
        if args.json:
            print(json.dumps(event.to_dict(), default=str), file=stream, flush=True)
        else:
            print(format_event(event, colour=colour, verbose=args.verbose),
                  file=stream, flush=True)
    return count


def cmd_scan(args) -> int:
    monitor = _build_monitor(args)
    events = _filter(monitor.scan(include_rotated=not args.no_rotated), args)
    events = list(events)
    if args.limit:
        events = events[-args.limit:]
    count = _emit(events, args)
    if not args.json:
        print(f"\n{count} event(s) from {monitor.describe_source()}")
        _print_summary(events)
    return 0


def cmd_watch(args) -> int:
    monitor = _build_monitor(args)
    if not args.json:
        print(f"# watching {monitor.describe_source()} - Ctrl+C to stop\n")
    try:
        _emit(_filter(monitor.stream(from_start=args.from_start), args), args)
    except KeyboardInterrupt:
        print("\n# stopped", file=sys.stderr)
    return 0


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

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", parents=[common],
                                 help="parse existing log content")
    scan.add_argument("-n", "--limit", type=int, help="show only the last N events")
    scan.add_argument("--no-rotated", action="store_true",
                      help="skip rotated files (auth.log.1, auth.log.2.gz, ...)")
    scan.set_defaults(func=cmd_scan)

    watch = subparsers.add_parser("watch", parents=[common],
                                  help="follow the log live")
    watch.add_argument("--from-start", action="store_true",
                       help="also emit what is already in the file")
    watch.set_defaults(func=cmd_watch)

    arp = subparsers.add_parser("arp", help="show local subnets and neighbour table")
    arp.add_argument("--json", action="store_true")
    arp.set_defaults(func=cmd_arp)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except MonitorError as error:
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
