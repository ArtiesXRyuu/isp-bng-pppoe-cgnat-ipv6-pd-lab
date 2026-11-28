"""Validate the local migration sequence and stable SQL policy contract."""

from automation.runtime import HASH, LabError
from automation.stage02 import load_lock
from automation.subscriber_manager.database import migration_sql, migrations


def main():
    lock = load_lock()["stage05"]
    if not HASH.fullmatch(lock["schema"]["sha256"]) or lock["schema"]["version"] != "3.2.5":
        raise LabError("invalid FreeRADIUS PostgreSQL schema reference")
    records = migrations()
    implementation = "".join(sql for _, _, sql in records)
    for name in (
        "radcheck",
        "radreply",
        "radgroupcheck",
        "radgroupreply",
        "radacct",
        "radpostauth",
    ):
        if f"CREATE TABLE {name} " not in implementation:
            raise LabError(f"missing FreeRADIUS schema contract for {name}")
    if any(
        token in implementation.upper()
        for token in ("DROP TABLE", "TRUNCATE ", "DELETE FROM RADACCT")
    ):
        raise LabError("destructive change in forward migrations")
    compiled = migration_sql(records)
    if not compiled.startswith("BEGIN;") or not compiled.endswith("COMMIT;\n"):
        raise LabError("migrations are not enclosed in one transaction")
    print(f"{len(records)} PostgreSQL migrations checked for static schema and checksum contract")


if __name__ == "__main__":
    main()
