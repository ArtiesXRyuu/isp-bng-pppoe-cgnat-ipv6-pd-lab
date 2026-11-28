"""Read retained flow evidence and correlate a verified allocation in PostgreSQL."""

import json
import re
import subprocess
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address

from automation.nat_allocator.allocator import VERSION, Mapping
from automation.nat_events import sealed_records
from automation.runtime import LabError

INCOMPLETE = {"result": "incomplete-evidence"}


def utc_timestamp(value):
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ValueError("an explicit UTC timestamp is required")
    return parsed.astimezone(UTC)


def validate_events(records, instance, deployment_generation, digest, block, port, at, tolerance):
    low, high = at - tolerance, at + tolerance
    checkpoints, gaps, flows, event_ids = {}, [], {}, set()
    for row in records:
        if (row["deployment"], row["deployment_generation"], row["cgn"]) != (
            instance,
            deployment_generation,
            "CGN-01",
        ):
            return None
        generation = row["generation"]
        if row["mapping_version"] != VERSION or row["mapping_sha256"] != digest:
            return None
        if row["event_id"] in event_ids:
            return None
        event_ids.add(row["event_id"])
        observed = utc_timestamp(row["observed_utc"])
        kind = row["type"]
        if kind == "CHECKPOINT":
            if row["evidence_source"] != "netlink-snapshot":
                return None
            if row["integrity"] == "reconciled":
                since = utc_timestamp(row["clean_since"])
                end = utc_timestamp(row["covered_until"])
                if not since <= end <= observed:
                    return None
                checkpoints.setdefault(generation, []).append((since, end))
        elif kind == "GAP":
            if row["evidence_source"] != "collector":
                return None
            since = utc_timestamp(row["since"]) if row.get("since") else observed
            gaps.append((generation, min(since, observed), max(since, observed)))
        elif kind in {"NEW", "DESTROY", "UPDATE"}:
            if (row["protocol"], row["external_ipv4"], row["external_port"]) != (
                block.protocol,
                block.external_ipv4,
                port,
            ):
                continue
            if (
                row["inside_ipv4"] != block.inside_ipv4
                or row["integrity"] != "observed"
                or row["evidence_source"] != "netlink-event"
            ):
                return None
            stamp = row.get("kernel_timestamp")
            if stamp:
                stamp = utc_timestamp(stamp)
                if not 0 <= (observed - stamp).total_seconds() <= tolerance.total_seconds() + 1:
                    return None
            flows.setdefault((generation, row["flow"], row["mark"]), []).append(
                (kind, observed, stamp)
            )
        else:
            return None
    if any(since <= high and end >= low for _, since, end in gaps):
        return None
    matches = []
    for (generation, _flow, mark), events in flows.items():
        starts = [(seen, stamp) for kind, seen, stamp in events if kind == "NEW"]
        stops = [(seen, stamp) for kind, seen, stamp in events if kind == "DESTROY"]
        # Before excluding a competing lifetime use bounds that favor possible overlap.
        if stops and max(seen for seen, _ in stops) < low:
            continue
        if starts and all(stamp and stamp > high for _, stamp in starts):
            continue
        if len(starts) != 1 or len(stops) != 1:
            return None
        (seen_start, kernel_start), (seen_stop, kernel_stop) = starts[0], stops[0]
        latest_start = (
            min(seen_start, kernel_start + timedelta(seconds=1)) if kernel_start else seen_start
        )
        # DESTROY observation can be delayed. Only its kernel timestamp supplies a lower bound.
        if not kernel_stop or not latest_start <= low <= high < kernel_stop <= seen_stop:
            return None
        beginning = min(low, kernel_start or seen_start)
        if any(
            g == generation and since <= seen_stop and end >= beginning for g, since, end in gaps
        ):
            return None
        if not any(
            since <= beginning and end >= seen_stop
            for since, end in checkpoints.get(generation, [])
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


def trace(cgnat, address, port, protocol, timestamp, version=None, *, generation=None):
    at = utc_timestamp(timestamp)
    if version is not None and version != VERSION:
        return {"result": "mapping-version-mismatch"}
    tolerance = timedelta(seconds=cgnat.options["clock_tolerance_seconds"])
    try:
        if generation is None:
            generation = json.loads(cgnat.state.read_text())["generation"]
        if not re.fullmatch(r"[0-9a-f]{32}", generation):
            return INCOMPLETE
        directory = cgnat.storage / "generations" / generation
        metadata = json.loads((directory / "generation.json").read_text())
        mapping = Mapping.load(json.loads((directory / "mapping.json").read_text()))
        if (metadata["mapping_sha256"], metadata["mapping_version"]) != (mapping.digest, VERSION):
            return {"result": "mapping-version-mismatch"}
        if (metadata["generation"], metadata["deployment"], metadata["profile"]) != (
            generation,
            cgnat.instance,
            mapping.profile,
        ):
            return INCOMPLETE
        block = mapping.reverse(address, port, protocol)
        if block is None:
            return {"result": "no-mapping"}
        mark = validate_events(
            sealed_records(directory),
            cgnat.instance,
            generation,
            mapping.digest,
            block,
            port,
            at,
            tolerance,
        )
        if mark is None:
            return INCOMPLETE
        journal = json.loads((directory / "grants.json").read_text())
        if journal["generation"] != generation:
            return INCOMPLETE
        grant = journal["history"].get(str(mark))
        if not grant or (
            grant["inside"],
            grant["node"],
            grant["mark"],
            grant["ingress"],
            grant["block_id"],
        ) != (block.inside_ipv4, block.bng, mark, block.ingress, block.block_id):
            return INCOMPLETE
        lease_end = min(grant["lease_until"], grant["verified_through"])
        if grant["retired_at"] is not None:
            lease_end = min(lease_end, grant["retired_at"])
        if (
            not grant["granted_at"]
            <= (at - tolerance).timestamp()
            <= (at + tolerance).timestamp()
            < lease_end
        ):
            return INCOMPLETE
        match = lookup(cgnat.aaa.db, block.inside_ipv4, at, tolerance)
        if match["result"] != "unique-verified-match":
            return match
        if (match["username"], match["class"]) != (grant["subscriber"], grant["class"]):
            return {"result": "conflicting-allocation"}
    except (OSError, KeyError, TypeError, ValueError, LabError, subprocess.SubprocessError):
        return INCOMPLETE
    return {
        "result": match["result"],
        "subscriber": match["username"],
        "class": match["class"],
        "mapping_version": VERSION,
        "mapping_sha256": mapping.digest,
        "deployment_generation": generation,
    }
