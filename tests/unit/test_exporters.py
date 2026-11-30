import json
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from automation.observability import COLLECTORS, bounded_command, collect_one, contract_document
from automation.topology import load_inventory, make_plan
from monitoring.exporters.aaa import parse_rows
from monitoring.exporters.bgp import observation
from monitoring.exporters.protocol import Contract
from monitoring.exporters.system import interface_stats


@pytest.mark.parametrize("payload", ["", "noise", "{}", '{"node": "bng-01"}'])
def test_malformed_or_empty_sql_is_not_measured_zero(payload):
    with pytest.raises((ValueError, KeyError)):
        parse_rows(payload)


def test_strict_interface_schema_and_dynamic_device_filtering():
    row = {"bytes": 12, "packets": 1, "errors": 0, "dropped": 0}
    stats = {"rx": dict(row), "tx": dict(row)}
    assert (
        interface_stats(
            json.dumps(
                [
                    {"ifname": "veth0", "stats64": stats},
                    {"ifname": "ppp123"},
                ]
            ),
            {"veth0"},
        )["veth0"]["tx"]["bytes"]
        == 12
    )
    for value in (-1, "1", False):
        stats["tx"]["bytes"] = value
        with pytest.raises(ValueError):
            interface_stats(json.dumps([{"ifname": "veth0", "stats64": stats}]), {"veth0"})
    with pytest.raises(ValueError):
        interface_stats("[]", {"veth0"})


def test_frr_schema_requires_expected_peer_and_integer_prefixes():
    router = SimpleNamespace(asn=100, remote_asn=200, router_id="192.0.2.1")
    peer = SimpleNamespace(family=4, remote="192.0.2.2")
    row = {"state": "Established", "remoteAs": 200, "pfxRcd": 6, "pfxSnt": 0}
    data = {"ipv4Unicast": {"as": 100, "routerId": router.router_id, "peers": {peer.remote: row}}}
    assert observation(data, router, peer) == (True, 6, 0)
    row["pfxRcd"] = True
    with pytest.raises(ValueError):
        observation(data, router, peer)
    row["state"] = "Active"
    assert observation(data, router, peer) == (False, None, None)
    with pytest.raises(KeyError):
        observation({}, router, peer)


def test_command_timeout_and_byte_limit():
    with pytest.raises(subprocess.TimeoutExpired):
        bounded_command(sys.executable, "-c", "import time; time.sleep(30)", timeout=0.12)
    with pytest.raises(ValueError, match="output limit"):
        bounded_command(sys.executable, "-c", "print('x'*600000)")
    assert bounded_command(sys.executable, "-c", "print(7)").stdout == "7\n"


def test_cycle_isolates_failed_collection_and_discards_partial_payload(monkeypatch):
    def broken(_context, _node, emit):
        emit("pppoe_active_sessions", 2)
        raise ValueError("private source data")

    inventory = load_inventory()
    context = SimpleNamespace(
        contract=Contract(contract_document(make_plan("full", inventory), inventory))
    )
    monkeypatch.setitem(COLLECTORS, "bng", broken)
    entry = collect_one(
        context,
        "bng",
        "bng-01",
        {("bng", "bng-01"): {"errors": 2, "last_success": None}},
        time.monotonic() + 1,
    )
    assert not entry["up"] and entry["samples"] == [] and entry["errors"] == 3
    assert entry["last_success"] is None
