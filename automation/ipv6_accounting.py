"""Record independently verified IA_PD authorization intervals."""

import json
from datetime import UTC, datetime
from ipaddress import IPv6Network
from uuid import UUID

from automation.subscriber_manager.database import copy_parameters


def utc(epoch):
    return datetime.fromtimestamp(epoch, UTC).isoformat()


def observe(db, instance, deployment, row, timing):
    values = [
        instance,
        deployment,
        row["lease_id"],
        row["subscriber"],
        row["class"],
        "isp-" + row["node"],
        row["sid"],
        row["terminal"],
        row["station"],
        row["prefix"],
        row["duid"],
        row["server"],
        1,
        row["ifindex"],
        row["group"],
        *(utc(timing[key]) for key in ("observed", "activated", "confirmed", "preferred", "valid")),
    ]
    query = copy_parameters(
        "lease",
        "instance uuid, deployment uuid, generation uuid, username text, class text, "
        "nas text, sid text, terminal text, station macaddr, prefix cidr, duid text, "
        "server_duid text, iaid bigint, ifindex int, device_group bigint, "
        "observed_at timestamptz, activated_at timestamptz, confirmed_until timestamptz, "
        "preferred_until timestamptz, valid_until timestamptz",
        [values],
    )
    return db.psql(
        query
        + """
        INSERT INTO ipv6_pd_evidence (
            instance, deployment, generation, username, class, nas, sid, terminal, station,
            prefix, duid, server_duid, iaid, ifindex, device_group,
            observed_at, activated_at, confirmed_until, preferred_until, valid_until
        )
        SELECT lease.* FROM lease JOIN radius_dynamic_targets r
        ON (r.username, r.class, r.nasidentifier, r.acctsessionid,
            r.calledstationid, r.callingstationid)
        = (lease.username, lease.class, lease.nas, lease.sid, lease.terminal, lease.station::text)
        ON CONFLICT (generation) DO UPDATE SET
            confirmed_until = EXCLUDED.confirmed_until, preferred_until = EXCLUDED.preferred_until,
            valid_until = EXCLUDED.valid_until
        WHERE ipv6_pd_evidence.retired_at IS NULL
          AND ipv6_pd_evidence.confirmed_until <= EXCLUDED.confirmed_until
          AND ipv6_pd_evidence.valid_until > EXCLUDED.confirmed_until - interval '30 seconds'
        RETURNING generation;
        """,
        "isp_provision",
    ) == str(UUID(row["lease_id"]))


def retire(db, generation, stopped):
    db.psql(
        copy_parameters(
            "closed", "generation uuid, stopped timestamptz", [[generation, utc(stopped)]]
        )
        + "UPDATE ipv6_pd_evidence p SET retired_at = GREATEST(observed_at, closed.stopped) "
        "FROM closed WHERE p.generation = closed.generation AND p.retired_at IS NULL;",
        "isp_provision",
    )


def lookup(db, instance, network, moment):
    scoped = UUID(instance)
    prefix = IPv6Network(network)
    if prefix.prefixlen != 56 or moment.utcoffset() is None:
        raise ValueError("expected /56 and explicit event timestamp")
    instant = moment.astimezone(UTC).isoformat()
    value = db.psql(
        "BEGIN READ ONLY; "
        f"SELECT row_to_json(r) FROM "
        f"lookup_ipv6_delegation('{scoped}', '{prefix}', '{instant}') r; "
        "COMMIT;",
        "isp_report",
    )
    return json.loads(value)
