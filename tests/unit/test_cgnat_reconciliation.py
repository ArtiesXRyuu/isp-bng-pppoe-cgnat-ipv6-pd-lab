import json
from types import SimpleNamespace

import pytest

from automation import cgnat
from automation.cgnat import CGNAT, firewall_signature, validate_kernel_grants
from automation.ipam.validate import load_inventory
from automation.nat_events import atomic_json
from automation.render_cgnat import LEASE_SECONDS, render
from automation.runtime import LabError


def candidate(**extra):
    return {
        "inside": "100.64.0.10",
        "subscriber": "SUB-001",
        "node": "bng-01",
        "sid": "aabb",
        "class": "synthetic-class",
        "ifindex": 17,
        "interface": "ppp4",
        "block_id": 1,
        "ingress": "bng1",
        **extra,
    }


@pytest.fixture
def controlled(tmp_path, monkeypatch):
    cgn = CGNAT.__new__(CGNAT)
    cgn.generation = "a" * 32
    cgn.instance = "b" * 32
    cgn.storage = tmp_path
    cgn.state = tmp_path / "cgnat.json"
    cgn.mapping, cgn.plan, cgn.files = render("smoke", load_inventory())
    cgn.bngs = ["bng-01"]
    cgn.evidence_dir.mkdir(parents=True)
    cgn.aaa = object()
    identity = {"boot": "fixture", "nodes": {"bng-01": ["fixture", 3, 4, 5]}}
    monkeypatch.setattr(cgn, "runtime_identity", lambda: identity)
    atomic_json(
        cgn.state,
        {
            "phase": "configured",
            "generation": cgn.generation,
            "runtime": identity,
            "mapping_sha256": cgn.mapping.digest,
            "policy": {},
        },
    )
    atomic_json(
        cgn.grants,
        {"generation": cgn.generation, "serial": 0, "current": {}, "history": {}, "pending": False},
    )
    model = SimpleNamespace(clock=500.0, group=0, wanted=candidate(), kernel={}, actions=[])
    monkeypatch.setattr(cgnat, "monotonic", lambda: model.clock)
    monkeypatch.setattr(cgnat, "time", lambda: model.clock + 2000)

    def read(*args):
        return {**model.wanted, "link_group": model.group} if model.wanted else None

    def wanted(_fixture):
        row = read()
        return {row["inside"]: row} if row else {}

    def execute(node, *args, **options):
        assert node == "bng-01" and args[:3] == ("ip", "link", "set")
        model.group = int(args[-1])

    def install(node, active):
        model.actions.append((node, tuple(row["mark"] for row in active)))
        model.kernel[node] = tuple(
            (row["mark"], row["lease_mono"])
            for row in active
            if node == "cgn-01" or row["node"] == node
        )

    def verify(active):
        for node in ("bng-01", "cgn-01"):
            assert node in model.kernel or not active
            got = tuple(
                (mark, expiry)
                for mark, expiry in model.kernel.get(node, ())
                if expiry > model.clock
            )
            if got != tuple((row["mark"], row["lease_mono"]) for row in active):
                raise LabError("kernel mismatch")

    def clear(row):
        model.actions.append(("cleanup", row["mark"]))

    def block():
        install("bng-01", [])
        install("cgn-01", [])

    monkeypatch.setattr(cgnat, "open_grant", read)
    monkeypatch.setattr(cgn, "wanted", wanted)
    monkeypatch.setattr(cgn, "exec", execute)
    monkeypatch.setattr(cgn, "verify_grants", verify)
    monkeypatch.setattr(cgn, "install", install)
    monkeypatch.setattr(cgn, "block", block)
    monkeypatch.setattr(cgn, "delete_generation", clear)
    return cgn, model


def current(cgn):
    return cgn.load_grants()["current"]["100.64.0.10"]


def test_automatic_renewal_expires_and_new_class_reopens_after_quarantine(controlled):
    cgn, model = controlled
    assert cgn.sync(None)["enabled"] == ["SUB-001"]
    first = current(cgn)
    assert model.actions == [("cgn-01", (513,)), ("bng-01", (513,))]
    assert first["lease_mono"] == model.clock + LEASE_SECONDS
    model.clock += 5
    assert cgn.sync(None)["enabled"] == ["SUB-001"]
    assert current(cgn)["mark"] == first["mark"]
    assert current(cgn)["lease_mono"] == model.clock + LEASE_SECONDS
    assert current(cgn)["verified_through"] > first["verified_through"]
    model.clock += LEASE_SECONDS + 1
    assert all(expiry < model.clock for rows in model.kernel.values() for _, expiry in rows)
    model.wanted = candidate(ifindex=18, sid="ccdd", **{"class": "new synthetic Class"})
    model.group = 0
    assert cgn.sync(None)["quarantined"] == ["SUB-001"]
    assert not any(model.kernel.values())
    model.clock += 119
    assert cgn.sync(None)["quarantined"] == ["SUB-001"]
    model.clock += 1
    assert cgn.sync(None)["enabled"] == ["SUB-001"]
    assert current(cgn)["mark"] != first["mark"]
    assert (current(cgn)["ifindex"], model.group) == (18, current(cgn)["mark"])
    assert model.actions.count(("cleanup", first["mark"])) == 2


@pytest.mark.parametrize("failure", ["before-install", "after-cgn", "after-bng"])
def test_interrupted_transaction_recovers_without_reusing_the_mark(
    controlled, monkeypatch, failure
):
    cgn, model = controlled
    original_install = cgn.install
    original_write = cgnat.atomic_json

    def install(node, desired):
        if desired and (
            (failure == "before-install" and node == "cgn-01")
            or (failure == "after-cgn" and node == "bng-01")
        ):
            raise OSError("injected nft failure")
        original_install(node, desired)

    def write(path, journal):
        if failure == "after-bng" and any(row["enabled"] for row in journal["current"].values()):
            raise OSError("injected full disk")
        original_write(path, journal)

    monkeypatch.setattr(cgn, "install", install)
    monkeypatch.setattr(cgnat, "atomic_json", write)
    with pytest.raises(OSError):
        cgn.sync(None)
    assert not any(model.kernel.values())
    assert cgn.load_grants()["pending"]
    monkeypatch.setattr(cgn, "install", original_install)
    monkeypatch.setattr(cgnat, "atomic_json", original_write)
    assert cgn.sync(None)["quarantined"] == ["SUB-001"]
    assert not cgn.load_grants()["pending"]
    assert cgn.load_grants()["history"]["513"]["granted_at"] is None
    model.clock += 120
    assert cgn.sync(None)["enabled"] == ["SUB-001"]
    assert current(cgn)["mark"] == 1025


def test_failed_cleanup_stays_closed_and_does_not_start_quarantine(controlled, monkeypatch):
    cgn, model = controlled
    cgn.sync(None)
    original_clear = cgn.delete_generation

    def fail(_row):
        raise LabError("cleanup verification failed")

    monkeypatch.setattr(cgn, "delete_generation", fail)
    with pytest.raises(LabError, match="cleanup verification"):
        cgn.revoke_subscriber("SUB-001")
    assert not any(model.kernel.values())
    assert current(cgn).get("retired_monotonic") is None
    assert not current(cgn)["enabled"]
    monkeypatch.setattr(cgn, "delete_generation", original_clear)
    model.clock += 121
    assert cgn.sync(None)["quarantined"] == ["SUB-001"]
    assert current(cgn)["retired_monotonic"] == model.clock


def test_corrupt_journal_and_kernel_mismatch_fail_closed(controlled):
    cgn, model = controlled
    cgn.sync(None)
    model.kernel["cgn-01"] = ()
    assert cgn.sync(None)["quarantined"] == ["SUB-001"]
    cgn.grants.write_text("{invalid")
    with pytest.raises(json.JSONDecodeError):
        cgn.sync(None)
    assert not any(model.kernel.values())


def test_replacement_namespace_never_renews_existing_policy(controlled, monkeypatch):
    cgn, model = controlled
    cgn.sync(None)
    before = list(model.actions)
    monkeypatch.setattr(cgn, "runtime_identity", lambda: {"boot": "different"})
    with pytest.raises(LabError, match="namespace changed"):
        cgn.sync(None)
    assert model.actions == before
    assert current(cgn)["lease_mono"] == model.clock + 30


def test_reused_ifindex_for_different_class_is_never_labeled(controlled):
    cgn, model = controlled
    cgn.sync(None)
    cgn.revoke_subscriber("SUB-001")
    model.wanted = candidate(sid="new", **{"class": "new Class"})
    model.group = 0
    model.clock += 120
    with pytest.raises(LabError, match="repeated BNG interface"):
        cgn.sync(None)
    assert not any(model.kernel.values())
    assert model.group == 0


def test_kernel_json_checks_exact_types_timed_tuple_and_mark():
    row = candidate(mark=513)

    def timed(value):
        return {"elem": {"val": value, "timeout": 30, "expires": 28}}

    group = {"cgnat_live_bng1": ("set", [(("100.64.0.10", 513), row)])}
    data = {
        "family": "inet",
        "table": "isp_bng_baseline",
        "name": "cgnat_live_bng1",
        "flags": ["timeout"],
        "type": ["ipv4_addr", "mark"],
        "elem": [timed({"concat": ["100.64.0.10", 513]})],
    }
    document = {"nftables": [{"set": data}]}
    validate_kernel_grants(document, group, [])
    data["elem"][0]["elem"]["val"]["concat"][1] = 1025
    with pytest.raises(LabError, match="disagree"):
        validate_kernel_grants(document, group, [])
    data["elem"][0]["elem"]["val"]["concat"][1] = 513
    data["elem"][0]["elem"]["expires"] = 31
    with pytest.raises(LabError, match="unbounded"):
        validate_kernel_grants(document, group, [])


def test_kernel_forward_hook_policy_and_order_are_pinned():
    side = {"family": "inet", "table": "isp_bng_baseline"}
    jump = {"jump": {"target": "cgnat_forward"}}
    drop = {"drop": None}
    document = {
        "nftables": [
            {
                "chain": {
                    **side,
                    "name": "forward",
                    "type": "filter",
                    "hook": "forward",
                    "prio": 0,
                    "policy": "drop",
                }
            },
            {"chain": {**side, "name": "cgnat_forward"}},
            {"rule": {**side, "chain": "forward", "expr": [jump]}},
            {
                "rule": {
                    **side,
                    "chain": "cgnat_forward",
                    "expr": [{"counter": {"packets": 0}}, drop],
                }
            },
        ]
    }
    source = (
        "add rule inet isp_bng_baseline forward jump cgnat_forward\n"
        "add rule inet isp_bng_baseline cgnat_forward counter drop"
    )
    original = firewall_signature(document, source)
    document["nftables"][-1]["rule"]["expr"][0]["counter"]["packets"] = 42
    assert firewall_signature(document, source) == original
    document["nftables"][0]["chain"]["policy"] = "accept"
    with pytest.raises(LabError, match="hook or policy"):
        firewall_signature(document, source)


def test_reconciler_unit_has_instance_scope_and_bounded_runtime(monkeypatch):
    from automation import cgnat_reconcile as supervisor

    calls = []

    def run(*args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(supervisor, "run", run)
    instance = "b" * 32
    supervisor.start("smoke", instance)
    start, limits = calls[0]
    assert start[0] == "systemd-run"
    assert f"--unit=isp-bng-cgnat-{instance}" in start
    assert "--on-unit-inactive=5s" in start and "--property=RuntimeMaxSec=25s" in start
    assert start[-6:] == ("cgnat-cycle", "--profile", "smoke", "--instance", instance, "--apply")
    assert limits == {"timeout": 8}


def test_reconciler_rejects_changed_instance_before_discovering_containers(tmp_path, monkeypatch):
    from contextlib import nullcontext

    from automation import lifecycle
    from automation.cgnat_reconcile import cycle

    lab = tmp_path / "smoke"
    lab.mkdir()
    monkeypatch.setattr(lifecycle, "lab_lock", lambda wait=0: nullcontext())
    monkeypatch.setattr(
        lifecycle, "load_state", lambda *args: ({"cgnat": True}, {"instance": "b" * 32})
    )
    monkeypatch.setattr(lifecycle, "owned_containers", lambda *a: pytest.fail("opened replacement"))
    with pytest.raises(LabError, match="reconciler instance changed"):
        cycle(lab, "a" * 32)


@pytest.mark.parametrize("family", ["cgnat", "ipv6"])
def test_family_cycles_use_bounded_lock_contention(family, monkeypatch, capsys):
    from automation import cgnat_reconcile, lifecycle

    waits = []

    def busy(wait):
        waits.append(wait)
        raise LabError("lock busy") from BlockingIOError()

    monkeypatch.setattr(lifecycle, "lab_lock", busy)
    cgnat_reconcile.cycle(None, "instance", family)
    assert waits == [2]
    assert f"{family} reconciliation deferred" in capsys.readouterr().err


@pytest.mark.parametrize("family", ["cgnat", "ipv6", "bgp"])
def test_three_timer_contention_blocks_mutation(monkeypatch, capsys, family):
    from automation import lifecycle
    from automation.cgnat_reconcile import cycle

    def busy(wait):
        assert wait == 2
        raise LabError("lock held by another timer") from BlockingIOError()

    monkeypatch.setattr(lifecycle, "lab_lock", busy)
    cycle(None, "synthetic-instance", family)
    assert f"{family} reconciliation deferred" in capsys.readouterr().err


def test_command_budget_refuses_to_dispatch_expired_pass(monkeypatch):
    import subprocess

    from automation import runtime

    ticks = iter((0.0, 19.1))
    monkeypatch.setattr(runtime, "monotonic", lambda: next(ticks))
    with runtime.execution_budget(19), pytest.raises(subprocess.TimeoutExpired):
        runtime.run("must-not-launch")
