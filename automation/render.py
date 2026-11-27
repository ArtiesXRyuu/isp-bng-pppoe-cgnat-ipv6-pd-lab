"""Render a validated inventory as canonical Stage 01 JSON."""

import argparse
import json
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile

from automation.ipam.validate import DEFAULT_INVENTORY, ROOT, InventoryError, load_inventory

DEFAULT_OUTPUT = ROOT / "generated/inventory.json"


def canonical_json(inventory):
    return (json.dumps(inventory, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def render(source, output):
    payload = canonical_json(load_inventory(source))
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(dir=output.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(payload)
        temporary.replace(output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return sha256(payload).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    try:
        digest = render(args.inventory, args.output)
    except (InventoryError, OSError) as exc:
        print(f"Render failed: {exc}", file=sys.stderr)
        return 1
    print(f"SHA-256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
