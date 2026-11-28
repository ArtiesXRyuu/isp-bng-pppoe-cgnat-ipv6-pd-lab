"""Start and verify Stage 05 services inside the existing owned deployment."""

import json
import os
import re
import stat
import time
from pathlib import Path

from automation.ipam.validate import load_inventory
from automation.render_radius import RADIUS_DIR, aaa_plan, render
from automation.runtime import LabError, gate
from automation.stage02 import load_lock
from automation.subscriber_manager.database import (
    DB,
    DB_DIR,
    PASS,
    PG,
    ROLES,
    SOCKET,
    Database,
    copy_parameters,
    private_key,
)

AAA_STATE = "aaa.json"
DAE_PORT = 3799


def database_storage(profile, instance):
    if profile not in {"smoke", "full"} or not re.fullmatch(r"[0-9a-f]{32}", instance):
        raise LabError("invalid database storage identity")
    return Path("/var/lib/isp-bng-lab/data") / profile / instance


def private_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(value, handle)


def load_or_create_keys(storage, bngs):
    keys = storage / "keys.json"
    if not keys.exists():
        data = {name: private_key() for name in (*ROLES, *bngs, *(f"{b}-dae" for b in bngs))}
        private_json(keys, data)
    st = keys.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise LabError("unsafe AAA credential metadata")
    material = json.loads(keys.read_text())
    if any(not re.fullmatch(r"[0-9a-f]{64}", value) for value in material.values()):
        raise LabError("invalid AAA credential storage")
    return material


def firewall_rules(plan, name):
    nodes = plan["nodes"]
    role = nodes[name]["role"]
    aaa = nodes["aaa-01"]["management_ip"]
    db = nodes["db-01"]["management_ip"]
    bngs = ", ".join(row["management_ip"] for row in nodes.values() if row["role"] == "bng")
    rules = []
    direction = "input"
    if role == "aaa":
        rules = [
            f'iifname "eth0" ip saddr {{ {bngs} }} ip daddr {aaa} '
            "udp dport { 1812, 1813 } accept",
            "udp dport { 1812, 1813 } counter drop",
        ]
    elif role == "database":
        rules = [
            f'iifname "eth0" ip saddr {aaa} ip daddr {db} tcp dport 5432 accept',
            "tcp dport 5432 counter drop",
        ]
    elif role == "bng":
        address = nodes[name]["management_ip"]
        rules = [
            f'iifname "eth0" ip saddr {aaa} ip daddr {address} udp dport {DAE_PORT} accept',
            f"udp dport {DAE_PORT} counter drop",
        ]
    elif role in {"host", "cpe"}:
        direction = "output"
        rules = [
            f"ip daddr {aaa} udp dport {{ 1812, 1813 }} counter drop",
            f"ip daddr {db} tcp dport 5432 counter drop",
            f"ip daddr {{ {bngs} }} udp dport {DAE_PORT} counter drop",
        ]
    if not rules:
        return ""
    return (
        f"table inet isp_aaa_access {{ chain guard {{ type filter hook {direction}"
        " priority -160; policy accept;\n" + "\n".join(rules) + "\n} }\n"
    )


class AAA:
    def __init__(self, path, profile, instance, rows, execute, docker):
        self.path = path
        self.profile = profile
        self.rows = rows
        self.execute = execute
        self.docker = docker
        self.inventory = load_inventory(path / "inventory.json")
        self.plan = aaa_plan(profile, self.inventory)
        self.hosts = self.plan["hosts"]
        self.bngs = [name for name in self.hosts if name.startswith("bng-")]
        self.storage = database_storage(profile, instance)
        self.state = path / AAA_STATE
        self.db = Database(execute, rows["db-01"])

    def exec(self, node, *args, **kwargs):
        return self.execute(self.rows[node], *args, **kwargs)

    def write(self, node, path, content, owner="root"):
        result = self.exec(
            node,
            "sh",
            "-ec",
            'umask 077; tmp=$(mktemp "$1.XXXXXX"); trap \'rm -f -- "$tmp"\' EXIT; '
            'cat >"$tmp"; chown "$2" "$tmp"; mv -f -- "$tmp" "$1"',
            "sh",
            path,
            owner,
            input_text=content,
            check=False,
        )
        if result.returncode:
            raise LabError(f"{node}: private file installation failed")

    def keys(self):
        return load_or_create_keys(self.storage, self.bngs)

    def pg(self, *command, **kwargs):
        return self.exec("db-01", "runuser", "-u", "postgres", "--", *command, **kwargs)

    def start_db(self):
        self.exec("db-01", "chmod", "0711", DB_DIR)
        self.exec("db-01", "install", "-d", "-m", "0700", PASS)
        self.exec("db-01", "install", "-d", "-m", "0700", "-o", "postgres", f"{DB_DIR}/data")
        self.exec("db-01", "install", "-d", "-m", "0775", "-o", "postgres", SOCKET)
        initialized = self.exec("db-01", "test", "-s", f"{DB_DIR}/data/PG_VERSION", check=False)
        if initialized.returncode:
            self.pg(
                f"{PG}/initdb",
                "-D",
                f"{DB_DIR}/data",
                "--auth-local=peer",
                "--auth-host=scram-sha-256",
                "--encoding=UTF8",
                "--locale=C.UTF-8",
                timeout=60,
            )
        files = render(self.profile, self.inventory)
        self.write("db-01", f"{DB_DIR}/data/pg_hba.conf", files["pg_hba.conf"], "postgres")
        self.write(
            "db-01",
            f"{DB_DIR}/data/postgresql.auto.conf",
            f"listen_addresses = '{self.hosts['db-01']}'\n"
            f"unix_socket_directories = '{SOCKET}'\n"
            "timezone = 'UTC'\npassword_encryption = 'scram-sha-256'\n"
            "log_statement = 'none'\nlog_min_error_statement = 'panic'\n"
            "log_parameter_max_length_on_error = 0\n",
            "postgres",
        )
        if not self.pg(f"{PG}/pg_ctl", "status", "-D", f"{DB_DIR}/data", check=False).returncode:
            return
        self.pg(
            f"{PG}/pg_ctl",
            "start",
            "-w",
            "-t",
            "20",
            "-D",
            f"{DB_DIR}/data",
            "-l",
            f"{DB_DIR}/data/server.log",
            timeout=25,
        )

    def database_running(self):
        return (
            self.pg(f"{PG}/pg_ctl", "status", "-D", f"{DB_DIR}/data", check=False).returncode == 0
        )

    def stop_db(self):
        if not self.pg(f"{PG}/pg_ctl", "status", "-D", f"{DB_DIR}/data", check=False).returncode:
            self.pg(
                f"{PG}/pg_ctl",
                "stop",
                "-m",
                "fast",
                "-w",
                "-t",
                "20",
                "-D",
                f"{DB_DIR}/data",
                timeout=25,
            )

    def radius_installed(self):
        return not self.exec(
            "aaa-01", "test", "-f", f"{RADIUS_DIR}/radiusd.conf", check=False
        ).returncode

    def radius_running(self):
        status = self.exec("aaa-01", "ss", "-H", "-uln", "sport", "=", ":1812", check=False)
        return status.returncode == 0 and f"{self.hosts['aaa-01']}:1812" in status.stdout.split()

    def start_radius(self):
        if self.radius_running():
            return
        check = self.exec(
            "aaa-01",
            "runuser",
            "-u",
            "freerad",
            "--",
            "freeradius",
            "-C",
            "-d",
            RADIUS_DIR,
            check=False,
            timeout=20,
        )
        if check.returncode:
            raise LabError(f"FreeRADIUS configuration validation failed (exit {check.returncode})")
        self.docker(
            "exec",
            "-d",
            "--user",
            "freerad",
            self.rows["aaa-01"]["Id"],
            "freeradius",
            "-f",
            "-P",
            "-d",
            RADIUS_DIR,
        )
        for _ in range(20):
            if self.radius_running():
                return
            time.sleep(0.25)
        raise LabError("FreeRADIUS did not bind the inventory address")

    def stop_radius(self):
        if not self.radius_running():
            return
        self.exec(
            "aaa-01",
            "sh",
            "-ec",
            'read -r pid < "$1"; test "$(cat "/proc/$pid/comm")" = freeradius; kill -TERM "$pid"',
            "sh",
            f"{RADIUS_DIR}/radiusd.pid",
        )
        for _ in range(20):
            if not self.radius_running():
                return
            time.sleep(0.25)
        raise LabError("FreeRADIUS did not stop before the deadline")

    def sql_network_ready(self):
        result = self.exec(
            "aaa-01",
            "runuser",
            "-u",
            "freerad",
            "--",
            "env",
            f"PGPASSFILE={RADIUS_DIR}/sql.pgpass",
            "psql",
            "-XqtA",
            "-w",
            "-h",
            self.hosts["db-01"],
            "-U",
            "isp_radius",
            "-d",
            DB,
            "-c",
            "SELECT 1",
            check=False,
        )
        return result.returncode == 0 and result.stdout.strip() == "1"

    def configure(self, *, pap=False):
        gate(load_lock(), "aaa")
        if self.state.exists():
            raise LabError("AAA is already configured for this instance")
        keys = self.keys()
        try:
            self.start_db()
            for role in ROLES:
                self.write("db-01", f"{PASS}/{role}.pgpass", f"*:*:{DB}:{role}:{keys[role]}\n")
            self.db.bootstrap(keys)
            self.db.migrate()
            self.db.seed(self.plan)
            self.set_capacity(False)
            if not (self.db.ready() and self.db.schema_ready() and self.db.seed_ready()):
                raise LabError("database readiness failed after migration and seed")
            self.exec("aaa-01", "install", "-d", "-m", "0700", "-o", "freerad", RADIUS_DIR)
            radius_keys = {**keys, "sql": keys["isp_radius"]}
            for file, content in render(
                self.profile, self.inventory, secrets=radius_keys, pap=pap
            ).items():
                if file != "pg_hba.conf":
                    self.write("aaa-01", f"{RADIUS_DIR}/{file}", content, "freerad")
            self.write(
                "aaa-01",
                f"{RADIUS_DIR}/sql.pgpass",
                f"{self.hosts['db-01']}:5432:{DB}:isp_radius:{keys['isp_radius']}\n",
                "freerad",
            )
            for node in self.bngs:
                self.exec(node, "install", "-d", "-m", "0700", RADIUS_DIR)
                self.write(node, f"{RADIUS_DIR}/radius.key", keys[node] + "\n")
                self.write("aaa-01", f"{RADIUS_DIR}/{node}.dae", keys[f"{node}-dae"] + "\n")
            if not self.sql_network_ready():
                raise LabError("FreeRADIUS SQL role could not query the database")
            self.start_radius()
            private_json(self.state, {"pap": pap})
            self.check_authentication(pap=pap)
        except BaseException:
            self.state.unlink(missing_ok=True)
            self.stop_radius()
            self.stop_db()
            raise

    def auth_request(self, node, attributes, *, wrong_secret=False, inspect_reply=False):
        text = (
            "\n".join(
                f"{name} = {value}" if name == "Message-Authenticator" else f'{name} = "{value}"'
                for name, value in attributes.items()
            )
            + "\n"
        )
        key = f"{RADIUS_DIR}/radius.key"
        if wrong_secret:
            key = f"{RADIUS_DIR}/negative.key"
            self.write(node, key, private_key() + "\n")
        try:
            result = self.exec(
                node,
                "radclient",
                "-b",
                *(["-x"] if inspect_reply else []),
                "-r",
                "1",
                "-t",
                "2",
                "-S",
                key,
                f"{self.hosts['aaa-01']}:1812",
                "auth",
                input_text=text,
                check=False,
            )
            if inspect_reply:
                response = result.stdout.partition("Received ")[2]
                result.stdout = "\n".join(
                    line
                    for line in response.splitlines()
                    if line.strip().startswith(("Access-", "Framed-Pool ", "Filter-Id "))
                )
            return result
        finally:
            if wrong_secret:
                self.exec(node, "rm", "-f", key)

    def check_authentication(self, *, pap=False):
        # Use a configured NAS path, valid credentials and a real physical circuit.
        # This proves SQL/AAA admission readiness independently of live PPP evidence.
        for node in self.bngs:
            circuit = next(
                (
                    row
                    for row in self.plan["circuits"]
                    if row[1] == f"isp-{node}" and self.db.subscriber_state(row[0]) == "active"
                ),
                None,
            )
            can_admit = circuit is not None
            if circuit is None:
                # Query a signed negative case when all accounts are deliberately suspended.
                circuit = next(row for row in self.plan["circuits"] if row[1] == f"isp-{node}")
            account, nas, ip, terminal, mac, *_ = circuit
            attrs = {
                "User-Name": account if can_admit else "SUB-000",
                "NAS-Identifier": nas,
                "NAS-IP-Address": ip,
                "Called-Station-Id": terminal,
                "Calling-Station-Id": mac,
                "Acct-Session-Id": private_key()[:16],
                "Message-Authenticator": "0x00",
                "User-Password" if pap else "CHAP-Password": (
                    self.db.credential(account) if can_admit else private_key()
                ),
            }
            reply = self.auth_request(node, attrs)
            expected = "Access-Accept" if can_admit else "Access-Reject"
            if expected not in reply.stdout:
                raise LabError(f"{node}: SQL-backed RADIUS readiness probe failed")
        return True

    def accounting_status(self):
        rows = self.db.psql(
            "SELECT username, acctsessionid, nasidentifier, "
            "now() - acctupdatetime <= interval '90 seconds' "
            "FROM radacct WHERE acctstoptime IS NULL ORDER BY username;",
            "isp_report",
        )
        return [
            dict(zip(("subscriber", "session", "nas", "fresh"), line.split("|"), strict=True))
            for line in rows.splitlines()
        ]

    def status(self, *, probe=True):
        result = {}
        checks = {
            "postgresql": lambda: self.pg(
                f"{PG}/pg_ctl", "status", "-D", f"{DB_DIR}/data", check=False
            ).returncode
            == 0,
            "sql": lambda: self.db.ready() and self.sql_network_ready(),
            "schema": self.db.schema_ready,
            "seed": self.db.seed_ready,
            "freeradius": self.radius_running,
        }
        for name, action in checks.items():
            try:
                result[name] = action()
            except LabError:
                result[name] = False
        result["authentication"] = "NOT RUN"
        result["accounting"] = []
        result["dynamic_authorization"] = "REQUIRES LIVE EVIDENCE"
        if all(result[name] for name in checks):
            if probe:
                try:
                    result["authentication"] = self.check_authentication(
                        pap=json.loads(self.state.read_text())["pap"]
                    )
                except LabError:
                    result["authentication"] = False
            result["accounting"] = self.accounting_status()
        result["ready"] = all(result[name] for name in checks) and result["authentication"] is True
        return result

    def set_capacity(self, enabled):
        self.db.psql(
            "INSERT INTO radius_fixture_capacity VALUES (true) ON CONFLICT DO NOTHING;"
            if enabled
            else "DELETE FROM radius_fixture_capacity;"
        )

    def bng_material(self, node):
        keys = self.keys()
        return keys[node], keys[f"{node}-dae"]

    def audit(self, username, actor, action):
        sql = copy_parameters(
            "intent", "username text, actor text, action text", [(username, actor, action)]
        )
        self.db.psql(
            sql + "INSERT INTO provisioning_events(actor, username, action) "
            "SELECT actor, username, action FROM intent;",
            "isp_provision",
        )
