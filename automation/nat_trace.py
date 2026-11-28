"""Read retained flow evidence and correlate a verified allocation in PostgreSQL."""

import json
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address

from automation.nat_allocator.allocator import VERSION, Mapping
from automation.nat_events import segments

INCOMPLETE = {"result": "incomplete-evidence"}


def utc_timestamp(value):
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError("an explicit UTC timestamp is required")
    return parsed.astimezone(UTC)


def evidence(directory):
    for path in segments(directory):
        with path.open() as source:
            for line in source:
                if not line.endswith("\n"):
                    raise ValueError("partially written evidence record")
                yield json.loads(line)


def validate_events(records, instance, digest, block, port, at, tolerance):
    low, high = at - tolerance, at + tolerance
    checkpoints, gaps, flows, event_ids = {}, {}, {}, set()
    for row in records:
        if row["deployment"] != instance or row["cgn"] != "CGN-01":
            continue
        generation = row["generation"]
        if row["mapping_version"] != VERSION or row["mapping_sha256"] != digest:
            return None
        if row["event_id"] in event_ids:
            return None
        event_ids.add(row["event_id"])
        observed = utc_timestamp(row["observed_utc"])
        kind = row["type"]
        if kind == "CHECKPOINT" and row.get("clean_since") and row["integrity"] == "reconciled":
            checkpoints.setdefault(generation, []).append(
                (utc_timestamp(row["clean_since"]), observed)
            )
        elif kind == "GAP":
            since = (
                utc_timestamp(row["since"])
                if row.get("since")
                else datetime.min.replace(tzinfo=UTC)
            )
            gaps.setdefault(generation, []).append((min(since, observed), max(since, observed)))
        elif kind in {"NEW", "DESTROY", "UPDATE"} and (
            row["protocol"],
            row["external_ipv4"],
            row["external_port"],
        ) == (block.protocol, block.external_ipv4, port):
            if row["inside_ipv4"] != block.inside_ipv4 or row["integrity"] != "observed":
                return None
            flows.setdefault((generation, row["flow"], row["mark"]), []).append((kind, observed))
    matches = []
    for (generation, _flow, mark), events in flows.items():
        starts = [when for kind, when in events if kind == "NEW"]
        stops = [when for kind, when in events if kind == "DESTROY"]
        if not starts or not stops:
            if (not starts or min(starts) <= high) and (not stops or max(stops) >= low):
                return None
            continue
        start, stop = min(starts), max(stops)
        if stop < low or start > high:
            continue
        if len(starts) != 1 or len(stops) != 1 or stop < start:
            return None
        beginning, ending = min(low, start), max(high, stop)
        if any(since <= ending and until >= beginning for since, until in gaps.get(generation, [])):
            return None
        if not any(
            since <= beginning and until >= ending
            for since, until in checkpoints.get(generation, [])
        ):
            return None
        matches.append(mark)
    return matches[0] if len(matches) == 1 else None


def lookup(database, address, at, tolerance):
    addr = str(IPv4Address(address))
    low, high = at - tolerance, at + tolerance
    values = ", ".join(f"('{t.isoformat()}'::timestamptz)" for t in (low, at, high))
    # Both literals are constructed from validated IPv4 and datetime values.
    sql = f"""
        BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
        SELECT row_to_json(candidate)
        FROM (VALUES {values}) AS times(t)
        CROSS JOIN LATERAL lookup_ipv4_allocation('{addr}'::inet, t) AS candidate;
        SELECT count(*) FROM radius_ipv4_intervals i
        WHERE i.framedipaddress = '{addr}'::inet
          AND '{high.isoformat()}'::timestamptz >=
              LEAST(i.admitted_at, i.observed_start, i.last_observed)
          AND (i.observed_stop IS NULL OR '{low.isoformat()}'::timestamptz < i.observed_stop
               OR (NOT i.complete AND i.observed_stop < i.last_observed
                   AND '{low.isoformat()}'::timestamptz <= i.last_observed));
        COMMIT;
    """
    entries = database.psql(sql, "isp_report").splitlines()
    results = [json.loads(row) for row in entries[:-1]]
    if len(results) != 3:
        return INCOMPLETE
    outcomes = {row["result"] for row in results}
    if len(outcomes) == 1 and "unique-verified-match" not in outcomes:
        return {"result": outcomes.pop()}
    if len(outcomes) != 1 or results[0] != results[1] or results[1] != results[2]:
        return INCOMPLETE
    if entries[-1] != "1":
        return {"result": "conflicting-allocation"}
    return results[1]


def trace(cgnat, address, port, protocol, timestamp, version=None):
    at = utc_timestamp(timestamp)
    if version is not None and version != VERSION:
        return {"result": "mapping-version-mismatch"}
    tolerance = timedelta(seconds=cgnat.options["clock_tolerance_seconds"])
    try:
        mapping = Mapping.load(json.loads((cgnat.storage / "mapping.json").read_text()))
        if mapping.digest != cgnat.mapping.digest:
            return {"result": "mapping-version-mismatch"}
        block = mapping.reverse(address, port, protocol)
        if block is None:
            return {"result": "no-mapping"}
        mark = validate_events(
            evidence(cgnat.storage), cgnat.instance, mapping.digest, block, port, at, tolerance
        )
        if mark is None:
            return INCOMPLETE
        grant = cgnat.load_grants()["history"].get(str(mark))
        if not grant or grant["inside"] != block.inside_ipv4 or grant["node"] != block.bng:
            return INCOMPLETE
    except (OSError, KeyError, TypeError, ValueError):
        return INCOMPLETE
    if (at + tolerance).timestamp() < grant["granted_at"] or (
        grant["retired_at"] and (at - tolerance).timestamp() > grant["retired_at"]
    ):
        return INCOMPLETE
    match = lookup(cgnat.aaa.db, block.inside_ipv4, at, tolerance)
    if match["result"] != "unique-verified-match":
        return match
    if (match["username"], match["class"]) != (grant["subscriber"], grant["class"]):
        return {"result": "conflicting-allocation"}
    return {
        "result": match["result"],
        "subscriber": match["username"],
        "class": match["class"],
        "mapping_version": VERSION,
        "mapping_sha256": mapping.digest,
    }
