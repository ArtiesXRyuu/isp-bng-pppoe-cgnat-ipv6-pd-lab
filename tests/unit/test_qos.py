from copy import deepcopy

import pytest

from automation.ipam.validate import load_inventory
from automation.qos import parse_filter_id, police_quantities, verify_tc
from automation.render_qos import plans
from automation.runtime import LabError


@pytest.mark.parametrize(
    "value",
    [
        "0/5000",
        "5000/0",
        "50/100",
        "0001/1",
        "1/-1",
        "1/1/1",
        "1e5/100",
        "1000001/5000",
        " 25000/5000",
        ["1/1", "2/2"],
    ],
)
def test_filter_id_rejects_ambiguous_or_invalid_rates(value):
    with pytest.raises(ValueError):
        parse_filter_id(value)


def sample():
    counters = {"bytes": 220, "packets": 2, "drops": 1, "overlimits": 1}
    root = {
        "kind": "tbf",
        "handle": "1:",
        "root": True,
        "options": {"rate": 3125000, "burst": 32000, "limit": 128000},
        **counters,
    }
    ingress = {"kind": "ingress", "handle": "ffff:"}
    police = {
        "kind": "police",
        "rate": 625000,
        "burst": 24000,
        "index": 17,
        "control_action": {"type": "drop"},
        "stats": counters,
    }
    classifier = {
        "kind": "u32",
        "protocol": "all",
        "options": {
            "match": {"mask": 0, "value": 0, "off": 0, "offmask": ""},
            "actions": [police],
        },
    }
    return [root, ingress], [], [classifier]


def test_actual_unit_conversion_and_shared_tc_classifier():
    plan = plans(load_inventory())
    assert plan["premium"]["filter_id"] == "250000/50000"
    rate = parse_filter_id(plan["basic"]["filter_id"])
    assert rate.bytes_per_second == (3125000, 625000)
    state = verify_tc(*sample(), rate)
    assert state["downstream"]["limit"] == 128000 and state["upstream"]["drops"] == 1
    assert state["classifier"] == "u32/all"


@pytest.mark.parametrize("fault", ["ipv4", "second", "masked", "offload", "rate", "bursts", "drop"])
def test_disallowed_tc_evidence_cannot_be_ready(fault):
    qdisc, classes, filters = sample()
    (entry,) = filters
    opts = entry["options"]
    if fault == "ipv4":
        entry["protocol"] = "ip"
    if fault == "second":
        filters.append(deepcopy(entry))
    if fault == "masked":
        opts["match"]["mask"] = "0000ff00"
    if fault == "offload":
        opts["skip_sw"] = True
    if fault == "rate":
        opts["actions"][0]["rate"] = 50
    if fault == "bursts":
        qdisc[0]["options"]["burst"] = 0
    if fault == "drop":
        opts["actions"][0]["control_action"] = {"type": "continue"}
    with pytest.raises(LabError):
        verify_tc(qdisc, classes, filters, parse_filter_id("25000/5000"))


def test_iproute2_text_quantity_requires_same_json_policer_index():
    assert police_quantities("police 0x11 rate 5Mbit burst 25Kb mtu 1500b", 17) == (625000, 25600)
    qdisc, classes, filters = sample()
    police = filters[0]["options"]["actions"][0]
    police.pop("rate")
    police.pop("burst")
    state = verify_tc(
        qdisc,
        classes,
        filters,
        parse_filter_id("25000/5000"),
        police_text="police 0x11 rate 5Mbit burst 25Kb mtu 1500b",
    )
    assert state["upstream"]["burst"] == 25600
    with pytest.raises(LabError):
        police_quantities("police 0x10 rate 5Mbit burst 25Kb mtu 1500b", 17)


@pytest.mark.parametrize(
    "bad",
    [
        {"conform": 3},
        {"exceed": 0},
        {"rate": 625001},
        {"index": 18},
        {"burst_ticks": 0},
    ],
)
def test_exact_police_parameters_cannot_hide_behind_rounded_text(bad):
    _, _, filters = sample()
    action = filters[0]["options"]["actions"][0]
    kernel = {
        "rate": action["rate"],
        "index": action["index"],
        "exceed": 2,
        "conform": 0,
        "burst_ticks": 100,
    }
    qdisc, classes, filters = sample()
    qdisc[0]["options"].update(burst=312500, limit=468750)
    filters[0]["options"]["actions"][0]["burst"] = 625000
    verify_tc(qdisc, classes, filters, parse_filter_id("25000/5000"), kernel=kernel)
    with pytest.raises(LabError):
        verify_tc(qdisc, classes, filters, parse_filter_id("25000/5000"), kernel={**kernel, **bad})
    bad_queue = deepcopy(qdisc)
    bad_queue[0]["options"]["limit"] = 10_000_000
    with pytest.raises(LabError, match="queue or burst"):
        verify_tc(bad_queue, classes, filters, parse_filter_id("25000/5000"), kernel=kernel)
