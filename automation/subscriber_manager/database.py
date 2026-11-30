"""Local PostgreSQL operations using psql and stdin parameters."""

import csv
import hashlib
import io
import json
import re
import secrets

from automation.render_radius import DATABASE
from automation.runtime import LabError

ROLES = ("isp_owner", "isp_radius", "isp_provision", "isp_report")
DB = "isp_aaa"
DB_DIR = "/var/lib/isp-aaa"
PG = "/usr/lib/postgresql/16/bin"
SOCKET = "/var/run/postgresql"
PASS = "/run/isp-db"


def private_key():
    return secrets.token_hex(32)


def monitoring_role_sql():
    return [
        "SELECT pg_advisory_xact_lock(105060);",
        "SELECT 'CREATE ROLE isp_metrics NOLOGIN' WHERE NOT EXISTS "
        "(SELECT 1 FROM pg_roles WHERE rolname = 'isp_metrics') \\gexec",
        "ALTER ROLE isp_metrics NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
        "NOREPLICATION NOBYPASSRLS PASSWORD NULL;",
    ]


def bootstrap_sql(keys):
    # Generated hex has no metacharacters. This script travels only through stdin.
    if any(not re.fullmatch(r"[0-9a-f]{64}", keys.get(role, "")) for role in ROLES):
        raise LabError("invalid instance database credential")
    statements = ["BEGIN;", "SET password_encryption = 'scram-sha-256';"]
    for role in ROLES:
        statements += [
            f"SELECT 'CREATE ROLE {role} LOGIN' WHERE NOT EXISTS "
            f"(SELECT 1 FROM pg_roles WHERE rolname = '{role}') \\gexec",
            f"ALTER ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION "
            f"NOBYPASSRLS PASSWORD '{keys[role]}';",
            f"ALTER ROLE {role} SET timezone = 'UTC';",
        ]
    statements += [
        *monitoring_role_sql(),
        "COMMIT;",
        f"SELECT 'CREATE DATABASE {DB} OWNER isp_owner' WHERE NOT EXISTS "
        f"(SELECT 1 FROM pg_database WHERE datname = '{DB}') \\gexec",
        f"REVOKE ALL ON DATABASE {DB} FROM PUBLIC;",
        f"GRANT CONNECT, TEMPORARY ON DATABASE {DB} TO isp_owner, isp_provision;",
        f"GRANT CONNECT ON DATABASE {DB} TO isp_radius, isp_report;",
        f"\\connect {DB} postgres",
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC;",
        "GRANT USAGE ON SCHEMA public TO isp_owner, isp_radius, isp_provision, isp_report;",
    ]
    return "\n".join(statements) + "\n"


def migrations(directory=DATABASE / "migrations"):
    result = []
    for path in sorted(directory.glob("*.sql")):
        if not re.fullmatch(r"[0-9]{3}_[a-z_]+\.sql", path.name):
            raise LabError(f"invalid migration filename {path.name}")
        data = path.read_bytes()
        result.append((path.stem, hashlib.sha256(data).hexdigest(), data.decode()))
    if not result or len({name[:3] for name, _, _ in result}) != len(result):
        raise LabError("empty or conflicting migration sequence")
    return result


def migration_sql(records):
    statements = [
        "BEGIN;",
        "SELECT pg_advisory_xact_lock(105050);",
        "CREATE TABLE IF NOT EXISTS schema_migrations "
        "(name text PRIMARY KEY, checksum text NOT NULL, "
        "applied_at timestamptz NOT NULL DEFAULT now());",
    ]
    for name, checksum, sql in records:
        statements += [
            "DO $$ BEGIN IF EXISTS (SELECT 1 FROM schema_migrations "
            f"WHERE name = '{name}' AND checksum <> '{checksum}') "
            f"THEN RAISE EXCEPTION 'migration checksum mismatch: {name}'; END IF; END $$;",
            f"SELECT NOT EXISTS (SELECT 1 FROM schema_migrations WHERE name = '{name}') "
            "AS pending \\gset",
            "\\if :pending",
            sql,
            f"INSERT INTO schema_migrations(name, checksum) VALUES ('{name}', '{checksum}');",
            "\\endif",
        ]
    statements.append("COMMIT;")
    return "\n".join(statements) + "\n"


def copy_parameters(table, definition, rows):
    # Fixed table/column definitions belong to the application. Values are COPY data.
    output = io.StringIO()
    csv.writer(output, lineterminator="\n").writerows(rows)
    return f"CREATE TEMP TABLE {table} ({definition});\nCOPY {table} FROM STDIN CSV;\n" + (
        output.getvalue() + "\\.\n"
    )


def seed_sql(book):
    batches = [
        (
            "profile_seed",
            "profile text, down_kbps integer, up_kbps integer",
            [(name, *rates) for name, rates in book["profiles"].items()],
        ),
        (
            "account_seed",
            "username text, status text, profile text, credential text",
            [(*record, private_key()) for record in book["subscribers"]],
        ),
        (
            "circuit_seed",
            "username text, nas text, address inet, terminal text, station macaddr, "
            "first_ip inet, last_ip inet",
            book["circuits"],
        ),
    ]
    sql = "".join(copy_parameters(*batch) for batch in batches)
    return (
        "BEGIN;\nSELECT pg_advisory_xact_lock(105051);\n"
        + sql
        + (DATABASE / "queries/seed.sql").read_text()
        + "\nCOMMIT;\n"
    )


class Database:
    def __init__(self, execute, row):
        self.execute = execute
        self.row = row

    def command(self, *args, sql=None, label="PostgreSQL operation"):
        # Avoid emitting psql diagnostics or bound password material.
        result = self.execute(self.row, *args, input_text=sql, check=False)
        if result.returncode:
            raise LabError(f"{label} failed (exit {result.returncode})")
        return result.stdout.strip()

    def psql(self, sql, role="isp_owner"):
        return self.command(
            "env",
            f"PGPASSFILE={PASS}/{role}.pgpass",
            f"{PG}/psql",
            "-XqAtw",
            "-v",
            "ON_ERROR_STOP=1",
            "-h",
            SOCKET,
            "-U",
            role,
            "-d",
            DB,
            sql=sql,
            label=f"SQL as {role}",
        )

    def bootstrap(self, keys):
        self.command(
            "runuser",
            "-u",
            "postgres",
            "--",
            f"{PG}/psql",
            "-Xq",
            "-v",
            "ON_ERROR_STOP=1",
            "-h",
            SOCKET,
            "-d",
            "postgres",
            sql=bootstrap_sql(keys),
            label="PostgreSQL role setup",
        )

    def migrate(self):
        # A previously deployed database may predate this non-login role.
        self.command(
            "runuser",
            "-u",
            "postgres",
            "--",
            f"{PG}/psql",
            "-Xq",
            "-v",
            "ON_ERROR_STOP=1",
            "-h",
            SOCKET,
            "-d",
            DB,
            sql="\n".join(("BEGIN;", *monitoring_role_sql(), "COMMIT;", "")),
            label="PostgreSQL monitoring role setup",
        )
        self.psql(migration_sql(migrations()))

    def seed(self, book):
        self.psql(seed_sql(book))

    def ready(self):
        return self.psql("SELECT 1;") == "1"

    def schema_ready(self):
        expected = [f"{name}|{checksum}" for name, checksum, _ in migrations()]
        installed = self.psql("SELECT name, checksum FROM schema_migrations ORDER BY name;")
        return installed.splitlines() == expected

    def seed_ready(self):
        return self.psql(
            "SELECT count(*) = 3 FROM service_profiles; "
            "SELECT count(*) >= 8 FROM subscribers; "
            "SELECT count(*) = 6 FROM subscriber_circuits;"
        ).splitlines() == ["t", "t", "t"]

    def subscriber_state(self, username):
        query = copy_parameters("target", "username text", [(username,)])
        return self.psql(
            query
            + "SELECT s.effective_status FROM subscriber_status s JOIN target USING (username);",
            "isp_provision",
        )

    def subscriber(self, username):
        data = copy_parameters("target", "username text", [(username,)])
        result = self.psql(
            data + "SELECT row_to_json(s) FROM subscriber_status s JOIN target USING (username);",
            "isp_provision",
        )
        if not result:
            raise LabError("unknown subscriber")
        return json.loads(result)

    def pending(self, username, kind):
        data = copy_parameters("target", "username text, kind text", [(username, kind)])
        result = self.psql(
            data + "SELECT row_to_json(a) FROM subscriber_runtime_actions a "
            "JOIN target USING (username, kind) WHERE state = 'pending';",
            "isp_provision",
        )
        return json.loads(result) if result else None

    def update_action(self, action, outcome, *, finished=False, token=None):
        data = copy_parameters(
            "target",
            "username text, kind text, generation uuid, state text, outcome text, token text",
            [
                (
                    action["username"],
                    action["kind"],
                    action["generation"],
                    "completed" if finished else "pending",
                    outcome,
                    token,
                )
            ],
        )
        result = self.psql(
            data + "UPDATE subscriber_runtime_actions a SET state = t.state, outcome = t.outcome, "
            "target_class = COALESCE(a.target_class, t.token), updated_at = clock_timestamp() "
            "FROM target t WHERE (a.username, a.kind, a.generation) = "
            "(t.username, t.kind, t.generation) AND a.state = 'pending' "
            "AND (t.token IS NULL OR a.target_class IS NULL OR a.target_class = t.token) "
            "RETURNING 1;",
            "isp_provision",
        )
        if result != "1":
            raise LabError("runtime action changed before reconciliation")
        return outcome

    def credential(self, username):
        query = copy_parameters("target", "username text", [(username,)])
        value = self.psql(
            query + "SELECT value FROM radcheck JOIN target USING (username) "
            "WHERE attribute = 'Cleartext-Password';"
        )
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise LabError("subscriber has no valid lab CHAP credential")
        return value
