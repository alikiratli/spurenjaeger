#!/usr/bin/env python3
"""Generate a realistic auth.log for development and demos.

    python tools/make_sample_log.py sample-auth.log --minutes 30
    python tools/make_sample_log.py --live sample-auth.log   # append forever

The --live mode is what makes `spurenjaeger watch -l sample-auth.log` testable
without provoking real login attempts against a machine.
"""

from __future__ import annotations

import argparse
import random
import time
from datetime import datetime, timedelta
from pathlib import Path

HOST = "kali"

# A believable mix: one local admin, one LAN peer, two internet scanners.
LOCAL_PEERS = ["192.168.1.42", "192.168.1.77"]
# RFC 5737 documentation ranges only: sample data must never point a finger at
# an address that belongs to someone.
REMOTE_PEERS = ["203.0.113.19", "198.51.100.204", "192.0.2.77"]
USERS = ["kali", "root", "admin", "ubuntu", "test", "oracle", "git"]

TEMPLATES = [
    ("sshd", "Accepted password for {user} from {ip} port {port} ssh2", 0.10),
    ("sshd", "Accepted publickey for {user} from {ip} port {port} ssh2: "
             "RSA SHA256:0mVQ3Yb6c8sB9pWv1uJk", 0.08),
    ("sshd", "Failed password for {user} from {ip} port {port} ssh2", 0.28),
    ("sshd", "Failed password for invalid user {user} from {ip} port {port} ssh2", 0.20),
    ("sshd", "Invalid user {user} from {ip} port {port}", 0.10),
    ("sshd", "Connection closed by authenticating user {user} {ip} port {port} "
             "[preauth]", 0.08),
    ("sshd", "pam_unix(sshd:session): session opened for user {user}(uid=0) "
             "by (uid=0)", 0.04),
    ("sudo", "    {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; "
             "COMMAND=/usr/bin/apt update", 0.06),
    ("sudo", "pam_unix(sudo:auth): authentication failure; logname={user} uid=1000 "
             "euid=0 tty=/dev/pts/0 ruser={user} rhost=  user={user}", 0.03),
    ("su", "FAILED SU (to root) {user} on pts/1", 0.02),
    ("login", "FAILED LOGIN (1) on '/dev/tty1' FOR '{user}', Authentication failure", 0.01),
]

_WEIGHTS = [entry[2] for entry in TEMPLATES]


def _peer(service: str) -> str:
    if service != "sshd":
        return ""
    # LAN traffic is the minority, as on a real host.
    pool = LOCAL_PEERS if random.random() < 0.35 else REMOTE_PEERS
    return random.choice(pool)


def make_line(stamp: datetime) -> str:
    service, template, _weight = random.choices(TEMPLATES, weights=_WEIGHTS)[0]
    message = template.format(
        user=random.choice(USERS),
        ip=_peer(service),
        port=random.randint(1024, 65535),
    )
    pid = random.randint(600, 9999)
    tag = f"{service}[{pid}]" if service != "sudo" else "sudo"
    # BSD syslog pads the day to two columns; %e is glibc-only, so do it by hand.
    when = f"{stamp.strftime('%b')} {stamp.day:>2} {stamp.strftime('%H:%M:%S')}"
    return f"{when} {HOST} {tag}: {message}"


def write_history(path: Path, minutes: int, count: int) -> None:
    now = datetime.now()
    start = now - timedelta(minutes=minutes)
    step = (now - start) / max(count, 1)
    with path.open("w", encoding="utf-8") as handle:
        for index in range(count):
            handle.write(make_line(start + step * index) + "\n")
    print(f"wrote {count} lines to {path}")


def append_live(path: Path, delay: float) -> None:
    print(f"appending to {path} every ~{delay}s - Ctrl+C to stop")
    try:
        while True:
            with path.open("a", encoding="utf-8") as handle:
                line = make_line(datetime.now())
                handle.write(line + "\n")
            print(line)
            time.sleep(random.uniform(delay * 0.4, delay * 1.6))
    except KeyboardInterrupt:
        print("\nstopped")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--minutes", type=int, default=60,
                        help="time span the generated history covers")
    parser.add_argument("--count", type=int, default=200, help="number of lines")
    parser.add_argument("--live", action="store_true",
                        help="keep appending new lines after writing history")
    parser.add_argument("--delay", type=float, default=2.0,
                        help="average seconds between live lines")
    parser.add_argument("--seed", type=int, help="make the output reproducible")
    args = parser.parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    write_history(args.path, args.minutes, args.count)
    if args.live:
        append_live(args.path, args.delay)


if __name__ == "__main__":
    main()
