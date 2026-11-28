"""Record independently verified IA_PD authorization intervals."""

import json
from datetime import UTC, datetime, timedelta
from ipaddress import IPv6Network
from uuid import UUID

from automation.subscriber_manager.database import copy_parameters


def utc(epoch):
    return datetime.fromtimestamp(epoch, UTC).isoformat()


def observe(db, instance, deployment, row, timing, coverage=None):
    generation = str(UUID(row["lease_id"]))
    observation = {
        "instance": instance,
        "deployment": deployment,
        "generation": generation,
        "username": row["subscriber"],
        "class": row["class"],
        "nas": "isp-" + row["node"],
        "sid": row["sid"],
        "terminal": row["terminal"],
        "station": row["station"],
        "prefix": row["prefix"],
        "duid": row["duid"],
        "server_duid": row["server"],
        "iaid": row["iaid"],
        "ifindex": row["ifindex"],
        "device_group": row["group"],
        "source": "odhcp6c-and-bng-route",
        "route_observed_at": utc(timing["route"]),
        **{key + "_at": utc(timing[key]) for key in ("observed", "activated")},
        **{key + "_until": utc(timing[key]) for key in ("confirmed", "preferred", "valid")},
    }
    proof = {}
    if coverage:
        proof = {
            "segment": coverage["segment"],
            "generation": generation,
            **{key: utc(coverage[key]) for key in ("starts_at", "stops_at", "grant_until")},
        }
    query = copy_parameters(
        "lease",
        "observation jsonb, coverage jsonb",
        [[json.dumps(observation), json.dumps(proof)]],
    )
    return (
        db.psql(
            query
            + "SELECT observe_ipv6_pd(observation, NULLIF(coverage, '{}'::jsonb)) FROM lease;",
            "isp_provision",
        )
        == generation
    )


def retire(db, generation, stopped):
    db.psql(
        copy_parameters(
            "closed", "generation uuid, stopped timestamptz", [[generation, utc(stopped)]]
        )
        + "SELECT retire_ipv6_pd(generation, stopped) FROM closed;",
        "isp_provision",
    )


def lookup(db, instance, network, moment, uncertainty=0):
    scoped = UUID(instance)
    prefix = IPv6Network(network)
    if prefix.prefixlen != 56 or moment.utcoffset() != timedelta(0):
        raise ValueError("expected /56 and explicit UTC timestamp")
    if type(uncertainty) is not int or not 0 <= uncertainty <= 30:
        raise ValueError("clock uncertainty must be whole seconds from 0 to 30")
    instant = moment.astimezone(UTC).isoformat()
    value = db.psql(
        "BEGIN READ ONLY; "
        f"SELECT row_to_json(r) FROM "
        f"lookup_ipv6_delegation('{scoped}', '{prefix}', '{instant}', {uncertainty}) r; "
        "COMMIT;",
        "isp_report",
    )
    return json.loads(value)
