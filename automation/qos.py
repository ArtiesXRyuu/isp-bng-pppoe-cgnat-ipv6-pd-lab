"""Verify the SQL, NAS and Linux shaper belonging to one live PPP generation."""

import json
import re
import subprocess
import sys
from dataclasses import dataclass
from decimal import Decimal

from automation.pppoe import COLUMNS, device_group, parse_sessions, require
from automation.runtime import LabError
from automation.subscriber_manager.dynamic import current_rate, live_target, open_record

ERRORS = (
    LabError,
    OSError,
    ValueError,
    TypeError,
    KeyError,
    AttributeError,
    IndexError,
    subprocess.SubprocessError,
)


@dataclass(frozen=True)
class Rate:
    download: int
    upload: int

    @property
    def bytes_per_second(self):
        return self.download * 125, self.upload * 125


def parse_filter_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,6}/[1-9][0-9]{0,6}", value):
        raise ValueError("Filter-Id must contain decimal download/upload kbit/s")
    down, up = map(int, value.split("/"))
    if not 1 <= up <= down <= 1_000_000:
        raise ValueError("Filter-Id is outside the supported bounds")
    return Rate(down, up)


def positive(options, name):
    value = options.get(name)
    require(type(value) is int and value > 0, f"missing positive tc {name}")
    return value


def stats(row):
    counters = row.get("stats", row)
    keys = ("bytes", "packets", "drops", "overlimits")
    values = {key: counters.get(key) for key in keys}
    require(
        all(type(value) is int and value >= 0 for value in values.values()), "missing tc statistics"
    )
    return values


def verify_tc(qdiscs, classes, filters, rate, *, police_text=None, kernel=None, root_filters=()):
    """Verify the pinned TBF plus one match-all u32 police action."""
    require(
        all(isinstance(rows, list) for rows in (qdiscs, classes, filters)),
        "tc JSON document must contain a list",
    )
    roots = [row for row in qdiscs if row.get("root") is True]
    ingress = [row for row in qdiscs if row.get("kind") == "ingress"]
    require(
        len(roots) == len(ingress) == 1
        and roots[0]["kind"] == "tbf"
        and ingress[0]["handle"] == "ffff:",
        "unexpected qdisc hierarchy",
    )
    root = roots[0]
    require(
        len(classes) <= 1
        and all(
            row.get("kind") == "tbf" and row.get("parent") == root["handle"] for row in classes
        ),
        "unexpected tc class hierarchy",
    )
    actions = [
        (entry, action)
        for entry in filters
        for action in entry.get("options", {}).get("actions", [])
    ]
    require(len(actions) == 1 and not root_filters, "unexpected shaping or policing actions")
    entry, police = actions[0]
    opts = entry["options"]
    match = opts.get("match")
    keys = [match] if isinstance(match, dict) else opts.get("keys", [])
    require(
        entry.get("kind") == "u32"
        and entry.get("protocol") == "all"
        and len(keys) == 1
        and type(keys[0].get("mask")) in (str, int)
        and int(str(keys[0]["mask"]), 16) == 0
        and not keys[0].get("offmask")
        and keys[0].get("off", 0) == 0
        and not opts.get("skip_sw")
        and not opts.get("link")
        and not opts.get("fwmark_mask")
        and not opts.get("input_dev")
        and not opts.get("offset_mask")
        and not opts.get("hash_mask")
        and police.get("kind") == "police",
        "ingress policer is missing or does not cover both IP families",
    )
    require(
        all(
            item is entry
            or item.get("kind") == "u32"
            and item.get("protocol") == "all"
            and set(item.get("options", {})) <= {"fh", "ht_divisor", "divisor", "not_in_hw"}
            for item in filters
        ),
        "unexpected ingress classifier",
    )
    root_options = root["options"]
    police_options = police.get("options", police).copy()
    source = "tc JSON"
    if police_text is not None and not {"rate", "burst"} <= police_options.keys():
        observed_rate, observed_burst = police_quantities(police_text, police.get("index"))
        police_options.setdefault("rate", observed_rate)
        police_options.setdefault("burst", observed_burst)
        source = "tc JSON with iproute2 police quantity readback"
    require(
        (root_options.get("rate"), police_options.get("rate")) == rate.bytes_per_second,
        "installed tc rate does not agree with Filter-Id",
    )
    control = police_options.get("control_action", police.get("control_action", {}))
    require(control.get("type") == "drop", "policer does not drop excess traffic")
    if kernel is not None:
        require(
            kernel["index"] == police.get("index")
            and kernel["rate"] == rate.bytes_per_second[1]
            and kernel["exceed"] == 2
            and kernel["conform"] == 0
            and kernel["burst_ticks"] > 0,
            "kernel police identity, exact rate, or conform/exceed action differs",
        )
        source = "tc JSON with exact rtnetlink police rate"
    elif police_text is not None:
        source = "rounded iproute2 text; exact rate unverified"
    burst = positive(root_options, "burst")
    limit = {key: root_options[key] for key in ("limit", "latency", "lat") if key in root_options}
    require(
        bool(limit) and all(type(value) in (float, int) and value > 0 for value in limit.values()),
        "missing TBF queue bounds",
    )
    if kernel is not None:
        down, up = rate.bytes_per_second
        # The pinned [shaper] defaults use a 100 ms downstream burst,
        # a 50 ms queue and one second of upstream tokens.
        require(
            abs(burst - down // 10) <= 1500
            and type(limit.get("limit")) is int
            and abs(limit["limit"] - int(down * 0.15)) <= 1500
            and abs(positive(police_options, "burst") - up) <= max(1500, up // 50),
            "queue or burst differs from the pinned shaper bounds",
        )
    return {
        "downstream": {
            "bytes_per_second": root_options["rate"],
            "burst": burst,
            **limit,
            **stats(root),
        },
        "upstream": {
            "bytes_per_second": police_options["rate"],
            "burst": positive(police_options, "burst"),
            **stats(police),
        },
        "classifier": "u32/all",
        "identity": {
            "root": root["handle"],
            "ingress": ingress[0]["handle"],
            "filter": opts.get("fh"),
            "police": police.get("index"),
        },
        "police_kernel": kernel,
        "police_quantity_source": source,
        "classes": len(classes),
    }


def police_quantities(text, expected_index):
    rows = re.findall(
        r"\bpolice 0x([0-9a-f]+)\s+rate (\d+(?:\.\d+)?)([KMG]?bit)\s+"
        r"burst (\d+(?:\.\d+)?)([KMG]?[bB])?(?:\s|$)",
        text,
    )
    require(
        len(rows) == 1 and type(expected_index) is int and int(rows[0][0], 16) == expected_index,
        "policer text and JSON index differ",
    )
    _, rate, unit, burst, burst_unit = rows[0]
    factors = {"bit": 1, "Kbit": 1000, "Mbit": 10**6, "Gbit": 10**9}
    scale = {"K": 1024, "M": 1024**2, "G": 1024**3}
    converted = Decimal(rate) * factors[unit] / 8
    require(converted == int(converted), "inexact displayed policing rate")
    return int(converted), int(Decimal(burst) * scale.get((burst_unit or "")[:1], 1))


def device(fixture, target):
    node, iface = target["node"], target["interface"]
    require(re.fullmatch(r"ppp[0-9]+", iface), "QoS requires the active PPP device")
    data = fixture.exec(node, "ip", "-j", "-details", "link", "show", "dev", iface, timeout=3)
    (row,) = json.loads(data.stdout)
    require(
        row["ifname"] == iface
        and "UP" in row["flags"]
        and type(row["ifindex"]) is int
        and row["ifindex"] > 0,
        "invalid BNG interface identity",
    )
    return row["ifindex"], int(row["group"]) if row.get("group") not in (None, "default") else 0


def inspect(fixture, subscriber, instance, target=None, *, admission=False):
    aaa = fixture.aaa
    target = live_target(fixture, subscriber) if target is None else target
    require(
        target is not None and open_record(aaa, target) == target["class"],
        "QoS has no authorized accounting generation",
    )
    index, group = device(fixture, target)
    require(
        group == device_group(instance, {**target, "ifindex": index}) or (admission and group == 0),
        "PPP kernel device group differs from the authentic session",
    )
    from automation.throughput import policy_revision

    original = (
        policy_revision(aaa.db, subscriber) if (fixture.path / "bgp.json").is_file() else None
    )
    rate = parse_filter_id(current_rate(aaa.db, subscriber))
    columns = (*COLUMNS, "radius-class", "rate-limit")
    rows = parse_sessions(
        fixture.cmd(target["node"], "show", "sessions", ",".join(columns)), columns
    )
    limits = [
        row["rate-limit"]
        for row in rows
        if row["username"] == subscriber
        and row["sid"] == target["sid"]
        and row["radius-class"] == target["class"]
        and row["ifname"] == target["interface"]
        and row["state"] == "active"
    ]
    require(
        len(limits) == 1 and parse_filter_id(limits[0]) == rate, "SQL and live NAS rates differ"
    )
    script = (
        'set -e; tc -j -r -s qdisc show dev "$1"; tc -j -d -s class show dev "$1"; '
        'tc -j -d -s filter show dev "$1" parent ffff:; tc -j filter show dev "$1" root'
    )
    output = fixture.exec(
        target["node"], "sh", "-ec", script, "stage08-tc", target["interface"], timeout=4
    ).stdout.lstrip()
    decoder = json.JSONDecoder()
    raw = []
    for _ in range(4):
        rows, used = decoder.raw_decode(output)
        raw.append(rows)
        output = output[used:].lstrip()
    require(not output, "unexpected trailing tc evidence")
    root_filters = raw.pop()
    police = [
        entry
        for row in raw[2]
        for entry in row.get("options", {}).get("actions", [])
        if entry.get("kind") == "police"
    ]
    old_output = (
        len(police) == 1 and not {"rate", "burst"} <= police[0].get("options", police[0]).keys()
    )
    text = None
    if old_output:
        text = fixture.exec(
            target["node"],
            "env",
            "LC_ALL=C",
            "tc",
            "-d",
            "filter",
            "show",
            "dev",
            target["interface"],
            "parent",
            "ffff:",
            timeout=3,
        ).stdout
    from automation.lab_namespace import namespace_run

    action = json.loads(
        namespace_run(
            fixture.rows[target["node"]],
            sys.executable,
            "-m",
            "automation.tc_police",
            str(index),
            timeout=3,
        ).stdout
    )
    shaping = verify_tc(*raw, rate, police_text=text, kernel=action, root_filters=root_filters)
    live = live_target(fixture, subscriber)
    profile = aaa.db.subscriber(subscriber)["profile"]
    require(
        live is not None
        and all(target.get(key) == value for key, value in live.items())
        and device(fixture, target) == (index, group)
        and open_record(aaa, target) == target["class"]
        and (original is None or original == policy_revision(aaa.db, subscriber))
        and (original is None or profile == original["profile"])
        and parse_filter_id(current_rate(aaa.db, subscriber)) == rate,
        "PPP generation or SQL plan changed during tc inspection",
    )
    return {
        "state": "ready",
        "subscriber": subscriber,
        "profile": profile,
        "interface": target["interface"],
        "ifindex": index,
        "group": group,
        "nas": target["node"],
        "sid": target["sid"],
        "ipv4": target["address"],
        "class": target["class"],
        "download_kbps": rate.download,
        "upload_kbps": rate.upload,
        "tc": shaping,
    }


def admits(fixture, instance, target):
    if not (fixture.path / "bgp.json").is_file():
        return True
    try:
        return (
            inspect(fixture, target["subscriber"], instance, target, admission=True)["state"]
            == "ready"
        )
    except ERRORS:
        return False


def status(fixture, instance):
    rows = {}
    for subscriber in fixture.book["subscribers"]:
        try:
            if fixture.aaa.db.subscriber_state(subscriber) != "active":
                rows[subscriber] = {"state": "disabled"}
                continue
            rows[subscriber] = inspect(fixture, subscriber, instance)
        except LabError as exc:
            rows[subscriber] = {"state": "pending", "reason": str(exc)}
        except ERRORS:
            rows[subscriber] = {"state": "pending", "reason": "invalid or unavailable QoS evidence"}
    return {"ready": all(row["state"] != "pending" for row in rows.values()), "subscribers": rows}
