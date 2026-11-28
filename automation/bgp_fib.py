"""Check owned provider FIBs and forwarded lookups against the inventory."""

from ipaddress import ip_address, ip_interface, ip_network

from automation.pppoe import require


def verify_rules(rows, family):
    expected = [
        {"priority": 0, "src": "all", "table": "local"},
        {"priority": 32766, "src": "all", "table": "main"},
    ]
    if family == 4:
        expected.append({"priority": 32767, "src": "all", "table": "default"})
    require(rows == expected, "unexpected policy-routing rules or selectors")


def route_key(row, family):
    dst = row["dst"] if row["dst"] != "default" else ("::/0" if family == 6 else "0.0.0.0/0")
    network = ip_network(dst)
    flags = set(row.get("flags", []))
    singleton = {
        "dst",
        "type",
        "table",
        "dev",
        "gateway",
        "protocol",
        "scope",
        "metric",
        "prefsrc",
        "flags",
        "pref",
        "nhid",
        "expires",
    }
    require(
        network.version == family
        and network.prefixlen > 0
        and set(row) <= singleton
        and not flags - {"linkdown"}
        and row.get("table", "main") in {"local", "main"}
        and "expires" not in row,
        "unexpected route table, source selector, multipath or forwarding attributes",
    )
    proto = str(row.get("protocol"))
    if proto == "186":
        proto = "bgp"
    return (
        str(network),
        row.get("table", "main"),
        row.get("type", "unicast"),
        row.get("dev"),
        row.get("gateway"),
        proto,
    )


def provider_addresses(topology, node, data, family):
    """Learn only kernel link-local addresses on approved inventory devices."""
    interfaces = {"lo": [ip_interface("127.0.0.1/8" if family == 4 else "::1/128")], "eth0": []}
    if family == 4:
        interfaces["eth0"] = [
            ip_interface(
                f"{topology['nodes'][node]['management_ip']}/"
                f"{ip_network(topology['management']).prefixlen}"
            )
        ]
    for link in topology["links"]:
        for end in link["endpoints"]:
            if end["node"].lower() == node:
                interfaces[end["interface"]] = [
                    ip_interface(item)
                    for item in end["addresses"]
                    if ip_interface(item).version == family
                ]
    observed = {}
    for item in data:
        dev = item["ifname"]
        require(dev in interfaces and dev not in observed, "unexpected provider device")
        found = [
            (ip_interface(f"{addr['local']}/{addr['prefixlen']}"), addr.get("broadcast"))
            for addr in item.get("addr_info", [])
        ]
        local = [value for value, _ in found if value.ip.is_link_local]
        require(len(local) <= 1, "ambiguous link-local provider addressing")
        advertised = [value for value, _ in found if not value.ip.is_link_local]
        require(
            sorted(advertised) == sorted(interfaces[dev]), "provider address differs from inventory"
        )
        require(
            all(
                not val.ip.is_link_local or (family == 6 and val.prefixlen == 64 and dev != "lo")
                for val, _ in found
            ),
            "unexpected link-local profile",
        )
        observed[dev] = found
    require(
        {dev for dev, configured in interfaces.items() if configured} <= observed.keys(),
        "provider interface with configured addresses is missing",
    )
    return observed


def verify_routes(rows, expected, addresses, family, nexthops):
    permitted = set(expected)
    origin = set(expected)
    for dev, values in addresses.items():
        for val, broadcast in values:
            local = (f"{val.ip}/{val.max_prefixlen}", "local", "local", dev, None, "kernel")
            permitted.add(local)
            origin.add(local)
            if dev != "lo":
                connected = (str(val.network), "main", "unicast", dev, None, "kernel")
                if not val.ip.is_link_local:
                    origin.add(connected)
                permitted.add(connected)
            elif family == 4:
                permitted.add((str(val.network), "local", "local", dev, None, "kernel"))
            if family == 4 and val.network.prefixlen <= 30:
                for address in (
                    broadcast,
                    str(val.network.broadcast_address),
                    str(val.network.network_address),
                ):
                    if address:
                        permitted.add((f"{address}/32", "local", "broadcast", dev, None, "kernel"))
        if family == 6:
            permitted.add(("ff00::/8", "local", "multicast", dev, None, "kernel"))
    seen = set()
    for row in rows:
        key = route_key(row, family)
        require(key in permitted and key not in seen, "unexpected or duplicate provider route")
        if "nhid" in row:
            require(
                key[-1] == "bgp"
                and type(row["nhid"]) is int
                and nexthops.get(row["nhid"]) == (key[4], key[3]),
                "unexpected kernel nexthop object",
            )
        if row.get("prefsrc"):
            require(
                any(val.ip == ip_address(row["prefsrc"]) for val, _ in addresses[key[3]]),
                "unexpected route preferred source",
            )
        seen.add(key)
    require(origin <= seen, "missing approved provider routes")


def verify_lookup(result, source, destination, ingress, gateway, device):
    (row,) = result
    require(
        ip_address(row["dst"]) == ip_address(destination)
        and row.get("from") == source
        and row.get("iif") in (None, ingress)
        and row.get("table", "main") == "main"
        and row.get("type", "unicast") == "unicast"
        and (row.get("gateway"), row.get("dev")) == (gateway, device)
        and not row.get("nexthops"),
        "effective forwarding differs from the approved provider path",
    )
