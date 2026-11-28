"""Parse the pinned odhcp6c script interface into bounded lease data."""

import re
from dataclasses import dataclass
from ipaddress import IPv6Network

from automation.ipam.prefix import belongs, lan_subnet

LIVE_EVENTS = {"bound", "updated", "rebound"}
END_EVENTS = {"started", "unbound", "stopped"}
MAX_VALID = 240
SAFETY_SECONDS = 2


@dataclass(frozen=True)
class Delegation:
    prefix: str
    lan: str
    gateway: str
    iaid: int
    preferred: int
    valid: int


def parse_prefixes(text, pool, iaid=1, lan_index=0, *, pd_iaid=None):
    if len(text) > 512 or len(text.split()) != 1:
        raise ValueError("expected exactly one delegated prefix")
    fields = text.split()[0].split(",")
    if len(fields) < 3:
        raise ValueError("incomplete PREFIXES record")
    network = belongs(fields[0], pool)
    if any(not re.fullmatch(r"[0-9]{1,10}", value) for value in fields[1:3]):
        raise ValueError("invalid delegation lifetime")
    preferred, valid = map(int, fields[1:3])
    if not 0 <= preferred <= valid <= MAX_VALID or valid <= SAFETY_SECONDS:
        raise ValueError("expired or invalid delegation lifetime")
    attributes = {}
    for field in fields[3:]:
        key, sep, value = field.partition("=")
        if not sep or key in attributes or key not in {"class", "excluded"}:
            raise ValueError("unexpected PREFIXES attribute")
        attributes[key] = value
    # Pinned script.c omits class for its default IAID. Only the patched
    # PD_IAID export independently identifies that bound entry.
    if pd_iaid is None and "class" not in attributes:
        raise ValueError("missing observed IAID")
    for value in (pd_iaid, attributes.get("class")):
        if value is not None and (
            not re.fullmatch(r"[0-9a-fA-F]{8}", value) or int(value, 16) != iaid
        ):
            raise ValueError("unexpected IAID")
    lan, gateway = lan_subnet(network, lan_index)
    if "excluded" in attributes:
        excluded = IPv6Network(attributes["excluded"], strict=True)
        if not excluded.subnet_of(network) or excluded == network or excluded.overlaps(lan):
            raise ValueError("invalid exclusion or excluded LAN subnet")
    return Delegation(str(network), str(lan), str(gateway), iaid, preferred, valid)


def ra_lifetimes(preferred_deadline, valid_deadline, now):
    valid = int(valid_deadline - now)
    if valid < 6:
        raise ValueError("insufficient valid lifetime for advertising")
    return {
        "preferred": min(valid, max(0, int(preferred_deadline - now))),
        "valid": valid,
        "router": min(18, valid),
        "rdnss": min(12, valid),
    }
