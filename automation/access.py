"""Apply and verify a single deployment's fail-closed Layer 2 configuration."""

import json

from automation.render_access import C_MTU, S_MTU, TRUNK_MTU, interface_name
from automation.runtime import LabError

DROP_PREF = 1000
TPID = "802.1ad"
CTAG = "802.1Q"


def ensure(condition, message):
    if not condition:
        raise LabError(message)


def specs(access):
    """Translate access intent to interfaces, memberships, and ingress classifiers."""
    nodes = {}

    def interface(node, name, **properties):
        return nodes.setdefault(node, {}).setdefault(interface_name(name), properties)

    def port(node, name, mtu, **properties):
        return interface(node, name, kind="veth", mtu=mtu, **properties)

    for circuit in access["circuits"]:
        port(circuit["cpe"], circuit["wan"], C_MTU, mac=circuit["mac"])
    for name, sw in access["switches"].items():
        bridge, outer = sw["bridge"], sw["outer"]
        interface(name, bridge, kind="bridge", mtu=C_MTU, protocol=CTAG)
        tags = sorted((sw["s_vlan"], row["c_vlan"]) for row in sw["customers"].values())
        port(name, sw["uplink"], TRUNK_MTU, filters=trunk_filters(tags))
        interface(
            name,
            outer,
            kind="vlan",
            mtu=S_MTU,
            protocol=TPID,
            vlan=sw["s_vlan"],
            parent=sw["uplink"],
            master=bridge,
            membership=[(cvid, False) for _, cvid in tags],
        )
        for name_port, row in sw["customers"].items():
            port(
                name,
                name_port,
                C_MTU,
                master=bridge,
                membership=[(row["c_vlan"], True)],
                filters=[("all", {"num_of_vlans": 0, "src_mac": row["mac"]})],
            )
    agg = access["aggregation"]
    interface(agg["node"], agg["bridge"], kind="bridge", mtu=TRUNK_MTU, protocol=TPID)
    for name, tags in agg["ports"].items():
        port(
            agg["node"],
            name,
            TRUNK_MTU,
            master=agg["bridge"],
            membership=[(svid, False) for svid in sorted({s for s, _ in tags})],
            filters=trunk_filters(tags),
        )
    for name, entries in access["bngs"].items():
        rows = list(entries.values())
        port(
            name,
            rows[0]["trunk"],
            TRUNK_MTU,
            filters=trunk_filters([(r["s_vlan"], r["c_vlan"]) for r in rows]),
        )
        for row in rows:
            interface(
                name,
                row["outer"],
                kind="vlan",
                mtu=S_MTU,
                protocol=TPID,
                vlan=row["s_vlan"],
                parent=row["trunk"],
            )
            interface(
                name,
                row["inner"],
                kind="vlan",
                mtu=C_MTU,
                protocol=CTAG,
                vlan=row["c_vlan"],
                parent=row["outer"],
            )
    return nodes


def trunk_filters(tags):
    return [
        (TPID, {"num_of_vlans": 2, "vlan_id": s, "vlan_ethtype": CTAG, "cvlan_id": c})
        for s, c in sorted(tags)
    ]


def tc_rules(device, allowed):
    for priority, (protocol, keys) in enumerate(allowed, 10):
        values = [part for key, value in keys.items() for part in (key, str(value))]
        yield (
            "tc",
            "filter",
            "add",
            "dev",
            device,
            "ingress",
            "pref",
            str(priority),
            "protocol",
            protocol,
            "flower",
            "skip_hw",
            *values,
            "action",
            "gact",
            "pass",
        )
    yield (
        "tc",
        "filter",
        "add",
        "dev",
        device,
        "ingress",
        "pref",
        str(DROP_PREF),
        "protocol",
        "all",
        "matchall",
        "skip_hw",
        "action",
        "gact",
        "drop",
    )


def links(exec_node):
    return {
        row["ifname"]: row for row in json.loads(exec_node("ip", "-d", "-j", "link", "show").stdout)
    }


def kind(row):
    return row.get("linkinfo", {}).get("info_kind")


def empty_interfaces(spec, exec_node):
    current = links(exec_node)
    for name, item in spec.items():
        if item["kind"] == "veth":
            state = current.get(name, {})
            ensure(kind(state) == "veth" and not state.get("master"), f"{name}: expected free veth")
            ensure(
                not json.loads(
                    exec_node("tc", "-j", "filter", "show", "dev", name, "ingress").stdout
                )
                and not any(
                    q["kind"] in {"ingress", "clsact"}
                    for q in json.loads(exec_node("tc", "-j", "qdisc", "show", "dev", name).stdout)
                ),
                f"{name}: unexpected ingress qdisc or filters",
            )
            addrs = json.loads(exec_node("ip", "-j", "addr", "show", "dev", name).stdout)[0]
            ensure(
                all(a["scope"] == "link" for a in addrs["addr_info"]),
                f"{name}: unexpected addresses on access veth",
            )
        else:
            ensure(name not in current, f"{name}: generated interface already exists")


def disable_bridge_netfilter(exec_node):
    # These proc knobs are resolved inside the owned container's network namespace.
    # The per-bridge hooks below are also disabled independently.
    exec_node(
        "namespace:sh",
        "-ec",
        "for f in /proc/sys/net/bridge/bridge-nf-call-iptables "
        "/proc/sys/net/bridge/bridge-nf-call-ip6tables "
        "/proc/sys/net/bridge/bridge-nf-call-arptables; "
        'do if [ -e "$f" ]; then printf "0\\n" > "$f"; fi; done',
    )


def create_interface(exec_node, name, item):
    if item["kind"] == "bridge":
        exec_node(
            "ip",
            "link",
            "add",
            name,
            "mtu",
            str(item["mtu"]),
            "type",
            "bridge",
            "vlan_filtering",
            "1",
            "vlan_default_pvid",
            "0",
            "vlan_protocol",
            item["protocol"],
            "stp_state",
            "0",
            "nf_call_iptables",
            "0",
            "nf_call_ip6tables",
            "0",
            "nf_call_arptables",
            "0",
        )
    if item["kind"] == "vlan":
        exec_node(
            "ip",
            "link",
            "add",
            "link",
            item["parent"],
            "name",
            name,
            "mtu",
            str(item["mtu"]),
            "type",
            "vlan",
            "protocol",
            item["protocol"],
            "id",
            str(item["vlan"]),
        )
    elif item["kind"] == "veth":
        exec_node("ip", "link", "set", "dev", name, "mtu", str(item["mtu"]))
        if "mac" in item:
            exec_node("ip", "link", "set", "dev", name, "address", item["mac"])
    exec_node("namespace:sysctl", "-w", f"net/ipv6/conf/{name}/disable_ipv6=1")


def prepare_node(spec, exec_node):
    if any(item["kind"] == "bridge" for item in spec.values()):
        disable_bridge_netfilter(exec_node)
    # Physical parents first, bridge parents second, then outer before inner.
    for name in sorted(spec, key=lambda n: ("veth", "bridge", "vlan").index(spec[n]["kind"])):
        create_interface(exec_node, name, spec[name])
    for name, item in spec.items():
        if "filters" in item:
            exec_node("tc", "qdisc", "add", "dev", name, "clsact")
            for command in tc_rules(name, item["filters"]):
                exec_node(*command)
        if "master" in item:
            exec_node("ip", "link", "set", "dev", name, "master", item["master"])
            for vid, untagged in item["membership"]:
                flags = ("pvid", "untagged") if untagged else ()
                exec_node("bridge", "vlan", "add", "dev", name, "vid", str(vid), *flags)


def tc_filters(exec_node, interface, stats=False):
    args = ["-s"] if stats else []
    data = json.loads(
        exec_node("tc", "-j", *args, "filter", "show", "dev", interface, "ingress").stdout
    )
    return [row for row in data if "actions" in row.get("options", {})]


def one_action(row, expected):
    return [
        action.get("control_action", {}).get("type") for action in row["options"]["actions"]
    ] == [expected]


def verify_filters(exec_node, name, allowed):
    rules = tc_filters(exec_node, name)
    ensure(len(rules) == len(allowed) + 1, f"{name}: incorrect number of ingress filters")
    for priority, (protocol, wanted) in enumerate(allowed, 10):
        row = rules[priority - 10]
        keys = row["options"].get("keys", {})
        # Flower also reports a derived eth_type when required by VLAN keys.
        ensure(
            row["pref"] == priority
            and row["protocol"].lower() == protocol.lower()
            and row["kind"] == "flower"
            and row.get("chain", 0) == 0
            and all(str(keys.get(k)).lower() == str(v).lower() for k, v in wanted.items())
            and not (keys.keys() - wanted.keys() - {"eth_type"})
            and one_action(row, "pass"),
            f"{name}: incorrect ingress allow rule {priority}",
        )
    drop = rules[-1]
    ensure(
        drop["kind"] == "matchall"
        and drop["pref"] == DROP_PREF
        and drop["protocol"] == "all"
        and drop.get("chain", 0) == 0
        and one_action(drop, "drop"),
        f"{name}: missing ingress catch-all drop",
    )


def verify_node(spec, exec_node, active):
    current = links(exec_node)
    has_bridge = any(item["kind"] == "bridge" for item in spec.values())
    if has_bridge:
        members = json.loads(exec_node("bridge", "-j", "vlan", "show").stdout)
        memberships = {row["ifname"]: row.get("vlans", []) for row in members}
        info = json.loads(exec_node("ip", "-j", "addr", "show").stdout)
        iface_ips = {row["ifname"]: row["addr_info"] for row in info}
    else:
        memberships, iface_ips = {}, {}
    for name, item in spec.items():
        state = current.get(name, {})
        ensure(
            kind(state) == item["kind"] and state["mtu"] == item["mtu"],
            f"{name}: link kind or MTU mismatch",
        )
        ensure(("UP" in state["flags"]) == active, f"{name}: administrative state mismatch")
        ensure(state.get("master") == item.get("master"), f"{name}: unexpected bridge membership")
        if "mac" in item:
            ensure(state["address"] == item["mac"], f"{name}: WAN MAC mismatch")
        if has_bridge:
            addr_info = iface_ips[name]
        else:
            addr_info = json.loads(exec_node("ip", "-j", "addr", "show", "dev", name).stdout)[0][
                "addr_info"
            ]
        ensure(not addr_info, f"{name}: unexpected IP address in the Layer 2 domain")
        attrs = state["linkinfo"].get("info_data", {})
        if item["kind"] == "bridge":
            attached = {n for n, status in current.items() if status.get("master") == name}
            expected = {n for n, entry in spec.items() if entry.get("master") == name}
            ensure(
                attached == expected,
                f"{name}: unexpected bridge members: {sorted(attached ^ expected)}",
            )
            ensure(
                attrs.get("vlan_filtering") == 1
                and attrs.get("vlan_default_pvid") == 0
                and attrs.get("stp_state") == 0
                and attrs.get("vlan_protocol", "").lower() == item["protocol"].lower()
                and all(
                    attrs.get(key, 0) == 0
                    for key in ("nf_call_iptables", "nf_call_ip6tables", "nf_call_arptables")
                ),
                f"{name}: unsafe bridge VLAN or netfilter settings",
            )
            # Without br_netfilter loaded there are no namespace proc knobs.
            exec_node(
                "sh",
                "-ec",
                "for f in /proc/sys/net/bridge/bridge-nf-call-iptables "
                "/proc/sys/net/bridge/bridge-nf-call-ip6tables "
                "/proc/sys/net/bridge/bridge-nf-call-arptables; "
                'do if [ -e "$f" ]; then [ "$(cat "$f")" = 0 ]; fi; done',
            )
        if item["kind"] == "vlan":
            parent = current[item["parent"]]
            ensure(
                (
                    state.get("link") == item["parent"]
                    or state.get("link_index") == parent["ifindex"]
                )
                and attrs.get("protocol", "").lower() == item["protocol"].lower()
                and attrs.get("id") == item["vlan"],
                f"{name}: VLAN protocol, parent or ID mismatch",
            )
        if "filters" in item:
            verify_filters(exec_node, name, item["filters"])
        expected_vlans = {
            (vid, frozenset({"PVID", "Egress Untagged"} if untagged else set()))
            for vid, untagged in item.get("membership", [])
        }
        actual = {
            (row["vlan"], frozenset(row.get("flags", [])))
            for row in memberships.get(name, [])
            if "vlanEnd" not in row
        }
        ensure(
            actual == expected_vlans and len(actual) == len(memberships.get(name, [])),
            f"{name}: VLAN membership, PVID or tagging mismatch",
        )
    ensure(not current.get("eth0", {}).get("master"), "management interface joined a bridge")


def verify_access(access, exec_for):
    for name, spec in specs(access).items():
        verify_node(spec, exec_for(name), active=True)


def configure_access(path, access, exec_for):
    status = path / "access-stage03"
    if status.exists():
        ensure(
            status.read_text() == "configured\n",
            "incomplete access configuration; destroy the instance",
        )
        verify_access(access, exec_for)
        return
    nodes = specs(access)
    veth = [
        (node, n)
        for node, spec in nodes.items()
        for n, row in spec.items()
        if row["kind"] == "veth"
    ]
    for node, spec in nodes.items():
        empty_interfaces(spec, exec_for(node))
    status.write_text("pending\n")
    try:
        for node, name in veth:
            exec_for(node)("ip", "link", "set", "dev", name, "down")
        for node, spec in nodes.items():
            prepare_node(spec, exec_for(node))
            verify_node(spec, exec_for(node), active=False)
        # No physical or virtual port is raised until every ingress rule has been checked.
        for node, spec in nodes.items():
            for name in spec:
                exec_for(node)("ip", "link", "set", "dev", name, "up")
        verify_access(access, exec_for)
        status.write_text("configured\n")
    except (Exception, KeyboardInterrupt):
        for node, name in veth:
            try:
                exec_for(node)("ip", "link", "set", "dev", name, "down")
            except Exception as exc:
                print(f"{node}:{name}: could not ensure port is down: {exc}", flush=True)
        raise
