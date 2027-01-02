"""Message-level rules that turn a syslog payload into a typed AuthEvent.

Each rule binds a service tag (sshd, sudo, su, login, ...) to a regular
expression over the syslog *message* part. Named groups map onto AuthEvent
fields; anything a rule cannot supply stays None.

Adding coverage for a new daemon means appending a Rule here - no other module
needs to change.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Pattern

from ..models import EventType

# Group name -> AuthEvent attribute. Groups not listed here are ignored.
_FIELD_MAP = {
    "user": "username",
    "target": "target_user",
    "ip": "source_ip",
    "port": "source_port",
    "method": "method",
    "tty": "tty",
    "command": "command",
}

_INT_FIELDS = {"source_port"}


@dataclass(slots=True)
class Rule:
    service: str
    event_type: EventType
    pattern: Pattern[str]
    #: static values merged into the event (rule-specific knowledge)
    defaults: dict[str, str] = field(default_factory=dict)
    #: marks the account as non-existent on the target host
    invalid_user: bool = False


def _rule(service: str, event_type: EventType, regex: str, **kwargs) -> Rule:
    return Rule(service, event_type, re.compile(regex), **kwargs)


# --------------------------------------------------------------------------
# OpenSSH
# --------------------------------------------------------------------------
SSHD_RULES = [
    _rule(
        "sshd", EventType.LOGIN_SUCCESS,
        r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)",
    ),
    _rule(
        "sshd", EventType.LOGIN_FAILURE,
        r"^Failed (?P<method>\S+) for invalid user (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)",
        invalid_user=True,
    ),
    _rule(
        "sshd", EventType.LOGIN_FAILURE,
        r"^Failed (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)",
    ),
    _rule(
        "sshd", EventType.LOGIN_FAILURE,
        r"^error: maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) "
        r"from (?P<ip>\S+) port (?P<port>\d+)",
    ),
    _rule(
        "sshd", EventType.INVALID_USER,
        r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?",
        invalid_user=True,
    ),
    _rule(
        "sshd", EventType.SESSION_OPENED,
        r"^pam_unix\(sshd:session\): session opened for user (?P<user>[^\s(]+)",
    ),
    _rule(
        "sshd", EventType.SESSION_CLOSED,
        r"^pam_unix\(sshd:session\): session closed for user (?P<user>[^\s(]+)",
    ),
    _rule(
        "sshd", EventType.LOGOUT,
        r"^Disconnected from (?:authenticating |invalid )?user (?P<user>\S+) (?P<ip>\S+) port (?P<port>\d+)",
    ),
    _rule(
        "sshd", EventType.CONNECTION_CLOSED,
        r"^Connection closed by (?:authenticating |invalid )?user (?P<user>\S+) (?P<ip>\S+) port (?P<port>\d+)",
    ),
    _rule(
        "sshd", EventType.CONNECTION_CLOSED,
        r"^Connection (?:closed|reset) by (?:invalid user \S+ )?(?P<ip>\d[\w.:]*) port (?P<port>\d+)",
    ),
]

# --------------------------------------------------------------------------
# sudo
# --------------------------------------------------------------------------
SUDO_RULES = [
    _rule(
        "sudo", EventType.PRIVILEGE_ESCALATION,
        r"^\s*(?P<user>\S+) : TTY=(?P<tty>\S*) ; PWD=\S* ; USER=(?P<target>\S+) ; COMMAND=(?P<command>.+)$",
    ),
    _rule(
        "sudo", EventType.LOGIN_FAILURE,
        r"^\s*(?P<user>\S+) : \d+ incorrect password attempts? ; TTY=(?P<tty>\S*)",
    ),
    _rule(
        "sudo", EventType.LOGIN_FAILURE,
        r"^pam_unix\(sudo:auth\): authentication failure;.*?\btty=(?P<tty>\S*).*?\brhost=(?P<ip>\S*)\s+user=(?P<user>\S+)",
    ),
    _rule(
        "sudo", EventType.LOGIN_FAILURE,
        r"^pam_unix\(sudo:auth\): authentication failure;.*?\buser=(?P<user>\S+)",
    ),
]

# --------------------------------------------------------------------------
# su / su-l
# --------------------------------------------------------------------------
SU_RULES = [
    _rule(
        "su", EventType.PRIVILEGE_ESCALATION,
        r"^(?:\+ )?Successful su for (?P<target>\S+) by (?P<user>\S+)",
    ),
    _rule(
        "su", EventType.LOGIN_FAILURE,
        r"^FAILED SU \(to (?P<target>\S+)\) (?P<user>\S+) on (?P<tty>\S+)",
    ),
    _rule(
        "su", EventType.SESSION_OPENED,
        r"^pam_unix\(su(?:-l)?:session\): session opened for user (?P<user>[^\s(]+)",
    ),
    _rule(
        "su", EventType.SESSION_CLOSED,
        r"^pam_unix\(su(?:-l)?:session\): session closed for user (?P<user>[^\s(]+)",
    ),
]

# --------------------------------------------------------------------------
# console / display-manager logins
# --------------------------------------------------------------------------
LOGIN_RULES = [
    _rule(
        "login", EventType.LOGIN_FAILURE,
        r"^FAILED LOGIN \(\d+\) on '(?P<tty>[^']+)' FOR '(?P<user>[^']+)'",
    ),
    _rule(
        "login", EventType.LOGIN_SUCCESS,
        r"^ROOT LOGIN\s+on '(?P<tty>[^']+)'",
        defaults={"username": "root"},
    ),
    _rule(
        "login", EventType.SESSION_OPENED,
        r"^pam_unix\(login:session\): session opened for user (?P<user>[^\s(]+)",
    ),
    _rule(
        "login", EventType.SESSION_CLOSED,
        r"^pam_unix\(login:session\): session closed for user (?P<user>[^\s(]+)",
    ),
]

#: Syslog tag -> rules. Tags are normalised (su-l -> su, sshd-session -> sshd).
RULES_BY_SERVICE: dict[str, list[Rule]] = {
    "sshd": SSHD_RULES,
    "sudo": SUDO_RULES,
    "su": SU_RULES,
    "login": LOGIN_RULES,
}

_TAG_ALIASES = {
    "sshd-session": "sshd",
    "sshd-auth": "sshd",
    "su-l": "su",
    "gdm-password": "login",
    "lightdm": "login",
    "sddm-helper": "login",
    "polkitd": "sudo",
}

#: Every raw syslog tag that leads to a rule, before normalisation. Sources that
#: select by tag (the journal) have to ask for all of these.
KNOWN_TAGS: frozenset[str] = frozenset(RULES_BY_SERVICE) | frozenset(_TAG_ALIASES)


def normalise_tag(tag: str) -> str:
    tag = tag.strip().lower()
    return _TAG_ALIASES.get(tag, tag)


def fields_from_match(match: re.Match[str], rule: Rule) -> dict[str, object]:
    """Translate regex groups into AuthEvent keyword arguments."""
    values: dict[str, object] = dict(rule.defaults)
    available = match.re.groupindex
    for group, attribute in _FIELD_MAP.items():
        if group not in available:
            continue
        captured = match.group(group)
        if not captured:
            continue
        values[attribute] = int(captured) if attribute in _INT_FIELDS else captured
    return values
