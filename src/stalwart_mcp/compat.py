"""Differences between Stalwart 0.16 and 1.x that the tools have to bridge.

Everything version-specific is decided by `Session.is_v1` (see jmap.py) and by the names
below. To drop 0.16: delete RENAMED and `wire`, and replace `read(obj, name)` by
`obj.get(name)`.

@gotcha Stalwart 1.0 renamed fields of the management objects without keeping aliases. A
        renamed field in a create or patch is refused (`invalidPatch`), but in the
        `properties` of a /get and in the code that reads the answer it is silently
        missing: a disabled domain looked enabled. Hence `read` and `wire`, and
        scripts/check_schema.py, which compares every name used here with the schema a
        Stalwart release ships.
"""

from __future__ import annotations

from typing import Any

# schema object -> {name in 1.x: name in 0.16}; only fields the tools use.
RENAMED: dict[str, dict[str, str]] = {
    "Domain": {"enable": "isEnabled"},
    "EmailAlias": {"enable": "enabled"},
    "PasswordCredential": {"otpUrl": "otpAuth"},
    "DmarcReport": {"dateRangeStart": "dateRangeBegin"},
    "SpamClassify": {"mailFrom": "envFrom", "rcptTo": "envRcptTo"},
}

# Sieve scripts the server writes itself. Clients cannot create or update them.
SERVER_SCRIPT_V1 = "managed"  # vacation, webmail rules and sender lists in one script
SERVER_SCRIPT_V0 = "vacation"


def wire(is_v1: bool, object_: str, name: str) -> str:
    """The field name to send for `name` (1.x spelling) to this server."""
    return name if is_v1 else RENAMED.get(object_, {}).get(name, name)


def read(obj: dict[str, Any], object_: str, name: str, default: Any = None) -> Any:
    """Field `name` (1.x spelling) of an object from either server version."""
    if name in obj:
        return obj[name]
    return obj.get(RENAMED.get(object_, {}).get(name, name), default)


def server_script(is_v1: bool) -> str:
    return SERVER_SCRIPT_V1 if is_v1 else SERVER_SCRIPT_V0


def is_server_script(is_v1: bool, name: str | None) -> bool:
    return (name or "").strip().lower() == server_script(is_v1)
