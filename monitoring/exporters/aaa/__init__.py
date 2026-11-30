"""Aggregate-only PostgreSQL and local FreeRADIUS collection."""

import json

from automation.subscriber_manager.database import DB, PG, SOCKET
from monitoring.exporters.protocol import number, require

FIELDS = {
    "starts": "accounting_starts_total",
    "stops": "accounting_stops_total",
    "open": "accounting_open_sessions",
    "pending": "accounting_pending_admissions",
    "stale": "accounting_stale_admissions",
    "expected": "pppoe_expected_sessions",
}
QUERY = """BEGIN READ ONLY;
SET LOCAL statement_timeout = '1500ms';
SET LOCAL ROLE isp_metrics;
SELECT row_to_json(metrics) FROM public.monitoring_aaa AS metrics ORDER BY node;
COMMIT;
"""


def parse_rows(output):
    records = {}
    for line in output.splitlines():
        row = json.loads(line)
        require(set(row) == {*FIELDS, "node", "accepts", "rejects"})
        node = row.pop("node")
        require(node in {"bng-01", "bng-02"} and node not in records)
        require(all(type(value) is int and number(value) >= 0 for value in row.values()))
        records[node] = row
    require(records, "aggregate query returned no rows")
    return records


def collect(context, node, emit):
    result = context.command(
        "db-01",
        "runuser",
        "-u",
        "postgres",
        "--",
        f"{PG}/psql",
        "-XqAtw",
        "-v",
        "ON_ERROR_STOP=1",
        "-h",
        SOCKET,
        "-d",
        DB,
        input_text=QUERY,
    )
    row = parse_rows(result.stdout)[node]
    for field, name in FIELDS.items():
        emit(name, row[field])
    for field, result in (("accepts", "accept"), ("rejects", "reject")):
        emit("auth_results_total", row[field], result=result)


def sql_health(context, _node, emit):
    result = context.command(
        "db-01",
        "runuser",
        "-u",
        "postgres",
        "--",
        f"{PG}/psql",
        "-XqAtw",
        "-v",
        "ON_ERROR_STOP=1",
        "-h",
        SOCKET,
        "-d",
        DB,
        input_text=QUERY,
        check=False,
    )
    if result.returncode:
        emit("sql_ready", 0)
    else:
        parse_rows(result.stdout)
        emit("sql_ready", 1)


def radius(context, node, emit):
    hosts = context.aaa.hosts
    output = context.command(node, "ss", "-H", "-uln", "sport", "=", ":1812").stdout
    emit("radius_ready", int(f"{hosts[node]}:1812" in output.split()))
