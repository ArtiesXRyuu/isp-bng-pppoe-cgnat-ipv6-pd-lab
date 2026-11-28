from automation.ipam.validate import load_inventory
from automation.nat_allocator.allocator import allocate
from automation.render_ipv6 import render


def test_ipv6cp_pd_and_scoped_native_firewall():
    inventory = load_inventory()
    plan, files = render("full", inventory)
    assert "ipv4=require" in files["bng-01.conf"] and "ipv6=allow" in files["bng-01.conf"]
    assert "ipv6_nd\nipv6_dhcp" in files["bng-01.conf"]
    assert "delegate=2001:db8:1000:8000::/49,56" in files["bng-02.conf"]
    assert "ipv6 ::11,::1" in files["cpe-01.peer"]
    assert set(plan["pools"]) == {"bng-01", "bng-02"}
    assert "meta nfproto ipv6 jump ipv6_forward" in files["bng-01.nft"]
    assert (
        "meta iif . meta iifgroup @pd_dev_sub_001 ip6 saddr @pd_net_sub_001" in files["bng-01.nft"]
    )
    assert (
        "meta oif . meta oifgroup @pd_dev_sub_001 ip6 daddr @pd_net_sub_001" in files["bng-01.nft"]
    )
    assert "udp sport 546 udp dport 547 accept" in files["bng-01.nft"]
    assert 'iifname "ppp-lab" icmpv6 type' in files["cpe-01.nft"]
    assert "packet-too-big" in files["cpe-01.nft"]
    assert "set 1432" in files["cpe-01.nft"]
    assert "exthdr frag exists" in files["internet-01.nft"]
    assert "cgn-01.nft" not in files
    assert not any(
        "snat" in body or "masquerade" in body
        for name, body in files.items()
        if name.endswith(".nft")
    )


def test_ipv4_canonical_hashes_are_unchanged():
    inventory = load_inventory()
    assert (
        allocate(inventory, "smoke").digest
        == "d817e1f7315b4c6925a1d8372a502a1f2a7ce092646df6aa1896071a7cfb0b86"
    )
    assert (
        allocate(inventory, "full").digest
        == "07135312d198dedfcbe2f7ee3e90c17a4e4cd722be585e76c3af976dc67722ab"
    )


def test_dad_accepts_unspecified_source_only_for_solicited_node_multicast():
    _, files = render("smoke", load_inventory())
    policy = files["cpe-01.nft"]
    for device in ("lan0", "ppp-lab"):
        for direction in ("iifname", "oifname"):
            assert (
                f'{direction} "{device}" icmpv6 type nd-neighbor-solicit ip6 hoplimit 255 '
                "ip6 saddr :: ip6 daddr ff02::1:ff00:0/104 accept"
            ) in policy
    assert "nd-neighbor-advert } ip6 hoplimit 255 ip6 saddr { fe80::/10, ::" not in policy
