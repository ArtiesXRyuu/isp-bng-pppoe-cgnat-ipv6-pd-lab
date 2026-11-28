"""Verify and render the inventory service plans in decimal kbit/s."""

import argparse

import yaml

from automation.ipam.validate import DEFAULT_INVENTORY, load_inventory
from automation.qos import parse_filter_id
from automation.render_radius import aaa_plan
from automation.stage02 import ROOT
from automation.topology import PROFILES


def plans(inventory):
    expected = {"basic": "25000/5000", "standard": "100000/20000", "premium": "250000/50000"}
    for profile in PROFILES:
        actual = aaa_plan(profile, inventory)["profiles"]
        converted = {name: f"{down}/{up}" for name, (down, up) in actual.items()}
        if converted != expected:
            raise ValueError("inventory and RADIUS service plan contract differ")
    return {
        name: {"download_kbps": rate.download, "upload_kbps": rate.upload, "filter_id": value}
        for name, value in expected.items()
        if (rate := parse_filter_id(value))
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", default=DEFAULT_INVENTORY, type=type(DEFAULT_INVENTORY))
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rendered = plans(load_inventory(args.inventory))
    if not args.check:
        output = ROOT / "generated" / "qos"
        output.mkdir(parents=True, exist_ok=True)
        (output / "service-plans.yml").write_text(yaml.safe_dump(rendered, sort_keys=False))
    print(f"{len(rendered)} inventory and RADIUS service plans verified")


if __name__ == "__main__":
    main()
