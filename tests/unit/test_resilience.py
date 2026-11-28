"""Exercise ownership overlays and durable fail-closed transitions."""

import json
from types import SimpleNamespace
from uuid import uuid4

import pytest

from automation.ipam.validate import load_inventory
from automation.render_pppoe import pppoe_plan
from automation.resilience import apply_owners, identity, load_record, rto, save_record
from automation.resilience.controller import Controller
from automation.runtime import LabError


@pytest.fixture
def scope(tmp_path):
    (tmp_path / "lab.clab.yml").write_text("owned topology\n")
    (tmp_path / "inventory.json").write_text("owned inventory\n")
    (tmp_path / "instance.json").write_text(json.dumps({"instance": uuid4().hex}))
    row = {
        "identity": identity(tmp_path),
        "operation": str(uuid4()),
        "epoch": str(uuid4()),
        "fence_epoch": str(uuid4()),
        "prior_epoch": None,
        "stage": "FAILOVER_PENDING",
        "old": "bng-01",
        "new": "bng-02",
        "subjects": ["SUB-001", "SUB-002", "SUB-003"],
        "opened": False,
        "phases": {},
    }
    return tmp_path, row


def test_runtime_ownership_and_passive_initial_discovery(scope):
    path, row = scope
    inventory = load_inventory()
    saved = pppoe_plan("full", inventory)
    assert saved["subscribers"]["SUB-001"]["home"] == "bng-01"
    save_record(path, row)
    now = apply_owners(path, pppoe_plan("full", inventory))
    assert now["subscribers"]["SUB-001"]["admission_blocked"]
    assert "SUB-001" in now["bngs"]["bng-01"]["interfaces"]
    row["stage"] = "OWNER_TRANSFERRED"
    save_record(path, row)
    now = apply_owners(path, pppoe_plan("full", inventory))
    assert "SUB-001" not in now["bngs"]["bng-01"]["interfaces"]
    assert "SUB-001" not in now["bngs"]["bng-02"]["interfaces"]
    row.update(stage="RECOVERED", opened=True)
    save_record(path, row)
    now = apply_owners(path, pppoe_plan("full", inventory))
    assert "SUB-001" not in now["bngs"]["bng-01"]["interfaces"]
    assert {"SUB-001", "SUB-004", "SUB-006"} <= now["bngs"]["bng-02"]["interfaces"].keys()
    assert now["subscribers"]["SUB-001"]["home"] == "bng-01"
    assert now["subscribers"]["SUB-001"]["active_owner"] == "bng-02"
    assert now["subscribers"]["SUB-006"]["account_status"] == "suspended"
    with pytest.raises(LabError, match="inventory circuit"):
        apply_owners(path, pppoe_plan("smoke", inventory))


@pytest.mark.parametrize("corruption", ["stage", "instance", "permissions", "symlink"])
def test_corrupt_or_stale_journal_rejected(scope, corruption):
    path, row = scope
    marker = path / "resilience.json"
    if corruption == "stage":
        row["stage"] = "UNKNOWN"
    if corruption == "instance":
        row["identity"]["boot"] = "old"
    save_record(path, row)
    assert marker.stat().st_mode & 0o777 == 0o600
    if corruption == "permissions":
        marker.chmod(0o644)
    if corruption == "symlink":
        marker.rename(path / "prior.json")
        marker.symlink_to(path / "prior.json")
    with pytest.raises(LabError, match="RECOVERY_REQUIRED"):
        load_record(path)


@pytest.mark.parametrize("failure", [LabError("missing fencing"), KeyboardInterrupt()])
def test_failed_fencing_blocks_transfer_and_persists_recovery(scope, failure):
    path, row = scope

    def stop(_row):
        raise failure

    unfinished = SimpleNamespace(
        path=path,
        fence=stop,
        retire=None,
        transfer=None,
        enable=None,
        reconnect=None,
        start_clients=None,
        verify=None,
    )
    save_record(path, row)
    with pytest.raises(type(failure)):
        Controller.run(unfinished, row)
    persisted = load_record(path)
    assert persisted["stage"] == "FAILOVER_PENDING"
    assert persisted["failure"] == "RECOVERY_REQUIRED"
    assert persisted["opened"] is False


def test_failed_cleanup_cannot_transfer(scope):
    path, row = scope

    def fail(_row):
        raise LabError("partial scoped cleanup")

    row["stage"] = "PRIMARY_FENCED"
    unfinished = SimpleNamespace(
        path=path,
        fence=None,
        retire=fail,
        transfer=None,
        enable=None,
        reconnect=None,
        start_clients=None,
        verify=None,
    )
    with pytest.raises(LabError, match="scoped cleanup"):
        Controller.run(unfinished, row)
    persisted = load_record(path)
    assert persisted["stage"] == "PRIMARY_FENCED"
    assert persisted["failure"] == "FAILED_FENCED"


def test_state_cannot_skip_evidence_and_rto_keeps_original_target(scope):
    path, row = scope
    with pytest.raises(LabError, match="invalid recovery"):
        Controller.advance(SimpleNamespace(path=path), row, "STANDBY_ENABLED")
    assert rto(10, 70)["met"]
    assert not rto(10, 70.001)["met"]
    with pytest.raises(LabError, match="non-monotonic"):
        rto(10, 9)


def test_failback_restores_home_and_preserves_static_assignment(scope):
    path, row = scope
    row.update(old="bng-02", new="bng-01", stage="RECOVERED", opened=True)
    save_record(path, row)
    now = apply_owners(path, pppoe_plan("full", load_inventory()))
    assert now["subscribers"]["SUB-001"]["active_owner"] == "bng-01"
    assert now["bngs"]["bng-01"]["interfaces"].keys() == {"SUB-001", "SUB-002", "SUB-003"}
    assert now["bngs"]["bng-02"]["interfaces"].keys() == {"SUB-004", "SUB-005", "SUB-006"}
