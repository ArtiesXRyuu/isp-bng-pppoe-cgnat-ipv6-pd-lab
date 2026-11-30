import copy

import pytest

from automation.observability import contract_document, render
from automation.topology import load_inventory, make_plan
from monitoring.exporters.protocol import Contract

NOW = {"wall": 1_700_000_000, "mono": 1001, "boot": "lab-boot"}


@pytest.fixture
def contract():
    inventory = load_inventory()
    return Contract(contract_document(make_plan("full", inventory), inventory))


def sample_snapshot(contract):
    entries = [
        dict(
            source=source,
            node=node,
            up=1,
            samples=[],
            started={"boot": NOW["boot"], "wall": NOW["wall"] - 1, "mono": 1000},
            observed={"boot": NOW["boot"], "wall": NOW["wall"] - 1, "mono": 1000},
            finished={"boot": NOW["boot"], "wall": NOW["wall"] - 0.9, "mono": 1000.1},
            duration=0.1,
            last_success={"boot": NOW["boot"], "wall": NOW["wall"] - 1, "mono": 1000},
            errors=0,
        )
        for source, nodes in contract.sources.items()
        for node in nodes
    ]
    sample = next(row for row in entries if row["source"] == "bng" and row["node"] == "bng-01")
    sample["samples"] = [["isp_lab_pppoe_active_sessions", {"node": "bng-01"}, 0, None]]
    return dict(
        version=2,
        cycle_started=entries[0]["started"],
        published={
            "boot": NOW["boot"],
            "wall": NOW["wall"] - 0.8,
            "mono": 1000.2,
        },
        entries=entries,
    )


def test_measured_zero_differs_from_missing(contract):
    snapshot = sample_snapshot(contract)
    rendered = contract.exposition("bng", contract.validate(snapshot, NOW))
    assert b'isp_lab_pppoe_active_sessions{node="bng-01"} 0' in rendered
    assert b'isp_lab_pppoe_active_sessions{node="bng-02"}' not in rendered


@pytest.mark.parametrize("value", [-1, False, "0", float("nan"), float("inf"), 2**65])
def test_reject_untrusted_values(contract, value):
    with pytest.raises(ValueError):
        contract.sample("isp_lab_pppoe_active_sessions", {"node": "bng-01"}, value)


@pytest.mark.parametrize("value", ["100.64.0.3", "SUB-001", "ppp0", "missing", "root-secret"])
def test_only_inventory_interfaces(contract, value):
    with pytest.raises(ValueError):
        contract.sample(
            "isp_lab_interface_bytes_total",
            {"node": "bng-01", "interface": value, "direction": "tx"},
            4,
        )


@pytest.mark.parametrize(
    "change",
    [
        {"boot": "different"},
        {"mono": 2000},
        {"wall": 1},
        {"wall": NOW["wall"] + 20},
        {"mono": 500, "wall": NOW["wall"] - 501},
    ],
)
def test_snapshot_rejects_reboots_stale_or_discontinuous_clocks(contract, change):
    snapshot = sample_snapshot(contract)
    snapshot["published"] = {**snapshot["published"], **change}
    with pytest.raises(ValueError):
        contract.validate(snapshot, NOW)


def test_source_deadline_and_partial_failure_preserve_timestamp_without_data(contract):
    snapshot = sample_snapshot(contract)
    bng = next(row for row in snapshot["entries"] if row["source"] == "bng")
    later = {**NOW, "mono": 1050, "wall": NOW["wall"] + 49}
    values = contract.validate(snapshot, later)["bng"]
    assert "isp_lab_pppoe_active_sessions" not in values
    assert len(values["isp_lab_source_last_success_timestamp_seconds"]) == 2
    bng.update(up=0, samples=[])
    assert "isp_lab_pppoe_active_sessions" not in contract.validate(snapshot, NOW)["bng"]
    assert "resources" in contract.validate(snapshot, NOW)


def test_missing_source_and_duplicate_series_invalidate_snapshot(contract):
    snapshot = sample_snapshot(contract)
    missing = copy.deepcopy(snapshot)
    missing["entries"].pop()
    with pytest.raises(ValueError):
        contract.validate(missing, NOW)
    bng = next(row for row in snapshot["entries"] if row["source"] == "bng")
    bng["samples"] *= 2
    with pytest.raises(ValueError):
        contract.validate(snapshot, NOW)


def test_smoke_does_not_render_nms_targets(tmp_path):
    contract = render("smoke", tmp_path)
    assert "nms-01" not in contract.roles
    assert "scrape_configs: []" in (tmp_path / "prometheus.yml").read_text()


def test_snapshot_cannot_extend_an_authoritative_grant(contract):
    snapshot = sample_snapshot(contract)
    grant = next(row for row in snapshot["entries"] if row["source"] == "grants")
    grant["samples"] = [
        ["isp_lab_forwarding_grants", {"node": grant["node"], "address_family": "ipv4"}, 4, 1000.5]
    ]
    recent = {**NOW, "mono": 1000.25, "wall": NOW["wall"] - 0.75}
    assert "isp_lab_forwarding_grants" in contract.validate(snapshot, recent)["grants"]
    assert "isp_lab_forwarding_grants" not in contract.validate(snapshot, NOW)["grants"]
